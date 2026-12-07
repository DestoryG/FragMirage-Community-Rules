import base64, hashlib, ipaddress, json, os, sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
POOLS_DIR, RULES_DIR, PACKS_DIR, DIST_DIR = ROOT / "pools", ROOT / "rules", ROOT / "packs", ROOT / "dist"

ALLOWED_REDIRECT_SUFFIXES = (
    ".alikunlun.com", ".akamaihd.net", ".steamserver.net",
    ".steamstatic.com", ".cdn.ubi.com", ".xboxlive.com", ".epicgames.com"
)

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def load_and_validate():
    pools_index = {}
    for p in sorted(POOLS_DIR.glob("*.json")):
        raw = p.read_bytes()
        doc = json.loads(raw)
        pid = doc["poolKey"]
        assert p.stem == pid, f"Pool filename {p.name} != poolKey {pid}"
        assert doc.get("vendor") in {"cloudflare", "fastly", "akamai", "cloudfront"}, f"Invalid vendor in {pid}"
        for cidr in doc.get("cidrs", []) + doc.get("excludeCidrs", []):
            ipaddress.ip_network(cidr, strict=False)
        for ip in doc.get("seedIps", []):
            ipaddress.ip_address(ip)
        pools_index[pid] = {
            "poolKey": pid,
            "title": doc.get("title", pid),
            "vendor": doc["vendor"],
            "version": doc.get("version", "1.0.0"),
            "path": f"pools/{p.name}",
            "sha256": sha256_bytes(raw),
            "size": len(raw)
        }

    rules_index = {}
    for r in sorted(RULES_DIR.glob("*.json")):
        raw = r.read_bytes()
        doc = json.loads(raw)
        rid = doc["id"]
        assert r.stem == rid, f"Rule filename {r.name} != id {rid}"

        deps = list(doc.get("dependencies", {}).get("pools", []))
        ip_opt = doc.get("ipOptimization", {})
        pool_key = ip_opt.get("poolKey")
        provider = ip_opt.get("provider", "none")
        # Dynamic per-domain CleanDoH pools on Frag rules are auto-registered by EdgeOptManager at runtime
        # and do not require a static CDN pool file unless explicitly listed in dependencies.pools or used by Mirage.
        is_dynamic_clean_doh = (
            provider == "clean_doh"
            and doc.get("connection", {}).get("engine") == "frag"
            and pool_key
            and pool_key not in pools_index
        )
        if pool_key and not is_dynamic_clean_doh and pool_key not in deps:
            deps.append(pool_key)
        for d in deps:
            assert d in pools_index, f"Rule {rid} references missing pool '{d}'"

        # Mirage Anti-MITM CI Gate
        conn = doc.get("connection", {})
        if conn.get("engine") == "mirage":
            m_opts = conn.get("mirageOptions", {})
            assert "verifyUpstreamCert" not in m_opts or m_opts["verifyUpstreamCert"] is True, \
                f"[SECURITY] Rule {rid} attempted to disable upstream cert verification"
            assert "allowedCertDomains" not in m_opts, \
                f"[SECURITY] Rule {rid} uses forbidden free-form allowedCertDomains"
            cert_policy = m_opts.get("certPolicy", "StrictTargetDomain")
            assert cert_policy in {"StrictTargetDomain", "VendorSharedEdgeCert"}, f"Invalid certPolicy in {rid}"
            if cert_policy == "VendorSharedEdgeCert":
                assert m_opts.get("sniOverride", "") == "" and pool_key in pools_index, \
                    f"[SECURITY] VendorSharedEdgeCert in {rid} requires empty SNI and valid poolKey"
            redir = m_opts.get("redirectTargetHost")
            if redir:
                assert redir.endswith(ALLOWED_REDIRECT_SUFFIXES), f"[SECURITY] Untrusted 302 host {redir} in {rid}"

            # PathTransforms Anti-Injection CI Gate
            ALLOWED_TRANSFORM_KEYS = {
                "pathPatterns", "methods", "appendUserAgent",
                "upsertCookies", "stripCookieKeys", "acceptLanguageOverride"
            }
            for pt in m_opts.get("pathTransforms", []):
                unknown_keys = set(pt.keys()) - ALLOWED_TRANSFORM_KEYS
                assert not unknown_keys, f"[SECURITY] Forbidden pathTransform keys {unknown_keys} in {rid}"
                methods = [m.upper() for m in pt.get("methods", ["GET", "HEAD"])]
                assert set(methods).issubset({"GET", "HEAD"}), \
                    f"[SECURITY] Rule {rid} pathTransforms may only target GET/HEAD, got {methods}"

                strings_to_check = [pt.get("appendUserAgent") or "", pt.get("acceptLanguageOverride") or ""]
                for k, v in (pt.get("upsertCookies") or {}).items():
                    assert not any(c in k for c in "=; \t\r\n\0"), f"[SECURITY] Invalid cookie key '{k}' in {rid}"
                    assert ";" not in v, f"[SECURITY] Semicolon injection in cookie value '{k}' in {rid}"
                    strings_to_check.append(v)
                strings_to_check.extend(pt.get("stripCookieKeys") or [])

                for s in strings_to_check:
                    assert not any(c in s for c in "\r\n\0"), f"[SECURITY] CRLF/Null control char detected in {rid}"

        meta = doc.get("metadata", {})
        rules_index[rid] = {
            "id": rid,
            "version": doc.get("version", "1.0.0"),
            "title": meta.get("title", rid),
            "description": meta.get("description", ""),
            "author": meta.get("author", "community"),
            "tags": meta.get("tags", []),
            "mutexGroup": doc.get("mutexGroup"),
            "engine": conn.get("engine", "frag"),
            "poolDependencies": deps,
            "geositeDependencies": doc.get("match", {}).get("geositeCodes", []),
            "domainCount": len(doc.get("match", {}).get("domains", [])),
            "path": f"rules/{r.name}",
            "sha256": sha256_bytes(raw),
            "size": len(raw)
        }

    packs_index = []
    for pk in sorted(PACKS_DIR.glob("*.json")):
        doc = json.loads(pk.read_bytes())
        for rid in doc.get("rules", []):
            assert rid in rules_index, f"Pack {pk.name} references unknown rule {rid}"
        packs_index.append(doc)

    return pools_index, rules_index, packs_index

def main():
    pools, rules, packs = load_and_validate()
    print(f"[OK] Validated {len(pools)} pools, {len(rules)} rules, {len(packs)} packs.")
    if "--check-only" in sys.argv:
        return

    DIST_DIR.mkdir(exist_ok=True)
    commit_sha = os.environ.get("GITHUB_SHA", "local-dev")
    index_doc = {
        "schemaVersion": 1,
        "commitSha": commit_sha,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pools": list(pools.values()),
        "rules": list(rules.values()),
        "packs": packs
    }
    index_bytes = json.dumps(index_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    (DIST_DIR / "index.json").write_bytes(index_bytes)

    priv_pem = os.environ.get("WORKSHOP_SIGNING_PRIVATE_KEY")
    if priv_pem:
        priv_key = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        # Convert DER signature or use IEEE P1363 (r||s) / DER supported by .NET DSASignatureFormat.Rfc3279DerSequence
        sig = priv_key.sign(index_bytes, ec.ECDSA(hashes.SHA256()))
        (DIST_DIR / "index.sig").write_text(base64.b64encode(sig).decode("ascii"), encoding="utf-8")
        print("[OK] Signed dist/index.json -> dist/index.sig")

if __name__ == "__main__":
    main()
