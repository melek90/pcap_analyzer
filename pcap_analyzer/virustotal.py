import json
import hashlib
import time
import requests
import os

VT_API_BASE = "https://www.virustotal.com/api/v3"
RATE_LIMIT_DELAY = 15.1
CACHE_FILE = "vt_cache.json"


class VirusTotalMixin:

    # ------------------------------------------------------------------ #
    # Cache helpers                                                        #
    # ------------------------------------------------------------------ #

    def _load_cache(self):
        """Load the local VT cache from disk. Returns a dict."""
        if os.path.isfile(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}

    def _save_cache(self, cache):
        """Persist the VT cache to disk."""
        try:
            with open(CACHE_FILE, "w") as f:
                json.dump(cache, f, indent=2)
        except IOError as e:
            print(f"[!] Could not save VT cache: {e}")

    # ------------------------------------------------------------------ #
    # Main entry point                                                     #
    # ------------------------------------------------------------------ #

    def check_carved_files(self, api_key, min_size=64):

        if not hasattr(self, "carved_files") or not self.carved_files:
            print("[-] No carved files to check.")
            return []

        cache = self._load_cache()
        results = []
        headers = {"x-apikey": api_key}
        total = len(self.carved_files)
        api_calls = 0

        print(f"[*] Checking {total} carved file(s) against VirusTotal...")
        print(f"[*] Cache file : {CACHE_FILE} ({len(cache)} entries)")

        for i, carved in enumerate(self.carved_files):
            path = carved.get("path")
            if not path or not os.path.isfile(path):
                continue

            size = os.path.getsize(path)
            if size < min_size:
                print(f"    [{i+1}/{total}] Skipping {os.path.basename(path)} "
                      f"(too small: {size} bytes)")
                continue

            sha256 = self._sha256(path)
            fname  = os.path.basename(path)

            # ── Cache hit ──────────────────────────────────────────────
            if sha256 in cache:
                print(f"    [{i+1}/{total}] {fname} → [CACHE HIT] {sha256[:16]}...")
                vt_result = cache[sha256]

            # ── Cache miss → call VT API ───────────────────────────────
            else:
                print(f"    [{i+1}/{total}] {fname} → [API CALL]  {sha256[:16]}...")
                vt_result = self._lookup_hash(sha256, headers)

                # Store in cache regardless of result (not_found, error, found)
                cache[sha256] = vt_result
                self._save_cache(cache)
                api_calls += 1

                # Rate limit only between real API calls
                if api_calls > 0 and i < total - 1:
                    needs_next_call = any(
                        self._sha256(c["path"]) not in cache
                        for c in self.carved_files[i+1:]
                        if c.get("path") and os.path.isfile(c.get("path", ""))
                        and os.path.getsize(c.get("path", "")) >= min_size
                    )
                    if needs_next_call:
                        print(f"    [~] Waiting {RATE_LIMIT_DELAY:.0f}s (rate limit)...")
                        time.sleep(RATE_LIMIT_DELAY)

            vt_result.update({
                "file":      fname,
                "path":      path,
                "sha256":    sha256,
                "size":      size,
                "file_type": carved.get("type", "Unknown"),
                "stream":    carved.get("stream", ""),
            })
            results.append(vt_result)

        print(f"\n[+] Done — {api_calls} API call(s) made, "
              f"{total - api_calls} served from cache.")

        self.vt_results = results
        self._print_vt_summary(results)
        return results

    # ------------------------------------------------------------------ #
    # Internal helpers (unchanged)                                         #
    # ------------------------------------------------------------------ #

    def _sha256(self, path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()

    def _lookup_hash(self, sha256, headers):
        url = f"{VT_API_BASE}/files/{sha256}"
        try:
            resp = requests.get(url, headers=headers, timeout=10)

            if resp.status_code == 404:
                return {
                    "status":     "not_found",
                    "severity":   "INFO",
                    "detections": 0,
                    "total":      0,
                    "message":    "Hash not found in VirusTotal database",
                    "vt_url":     None,
                }

            if resp.status_code == 429:
                print("    [!] Rate limit hit — waiting 60s...")
                time.sleep(60)
                return self._lookup_hash(sha256, headers)

            resp.raise_for_status()
            data = resp.json()

            stats = (data
                     .get("data", {})
                     .get("attributes", {})
                     .get("last_analysis_stats", {}))

            malicious  = stats.get("malicious",  0)
            suspicious = stats.get("suspicious", 0)
            total      = sum(stats.values())
            detections = malicious + suspicious
            severity   = self._vt_severity(detections)
            vt_url     = f"https://www.virustotal.com/gui/file/{sha256}"

            return {
                "status":     "found",
                "severity":   severity,
                "detections": detections,
                "malicious":  malicious,
                "suspicious": suspicious,
                "total":      total,
                "message":    f"{detections}/{total} engines detected this file",
                "vt_url":     vt_url,
            }

        except requests.exceptions.Timeout:
            return {
                "status":   "error",
                "severity": "INFO",
                "message":  "VirusTotal API timeout",
                "vt_url":   None,
            }
        except requests.exceptions.RequestException as e:
            return {
                "status":   "error",
                "severity": "INFO",
                "message":  f"API error: {e}",
                "vt_url":   None,
            }

    def _vt_severity(self, detections):
        if detections >= 10:
            return "HIGH"
        if detections >= 3:
            return "MEDIUM"
        if detections >= 1:
            return "LOW"
        return "INFO"

    def _print_vt_summary(self, results):
        print()
        print("=" * 60)
        print("VIRUSTOTAL RESULTS")
        print("=" * 60)
        if not results:
            print("[-] No results.")
            return
        for r in results:
            sev   = r.get("severity", "INFO")
            fname = r.get("file", "unknown")
            msg   = r.get("message", "")
            url   = r.get("vt_url", "")
            cached = "[CACHED] " if r.get("from_cache") else ""
            icon  = {"HIGH": "[!!!]", "MEDIUM": "[!]",
                     "LOW": "[~]", "INFO": "[ ]"}.get(sev, "[ ]")
            print(f"{icon} {cached}{fname} — {msg}")
            if url:
                print(f"      → {url}")
        print()