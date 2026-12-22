export interface UpstreamPatch {
  id: string;
  filename: string;
  repo: string;
  commit: string;
  severity: 'critical' | 'high' | 'medium';
  title: string;
  summary: string;
  filesChanged: string[];
  beforeOutcome: string;
  afterOutcome: string;
  verifyCommand: string;
  diff: string;
}

export const UPSTREAM_PATCHES: UpstreamPatch[] = [
  {
    id: 'patch-01',
    filename: '01-stacksync-workflows-cdk-privacy-health-isolation.patch',
    repo: 'stacksyncdata/stacksync-workflows-cdk',
    commit: '65b6621',
    severity: 'critical',
    title: 'Privacy-Safe 500 Envelopes, Versioned Module Isolation & Empty /health 503',
    summary:
      'Fixes three production hazards in lib/stacksync_cdk/app.py: (1) strips raw exception strings from HTTP 500 error responses and config load logs so customer data/secrets never leak, (2) isolates sibling helper modules in sys.modules per module version (v1 vs v2 never shadow each other), and (3) returns HTTP 503 on /health when zero module versions are discovered.',
    filesChanged: ['lib/stacksync_cdk/app.py'],
    beforeOutcome:
      'Unhandled exceptions return raw str(error) in 500 JSON; v1/v2 sibling helpers collide in sys.modules via global sys.path.insert(0); empty modules/ directory answers /health 200 OK.',
    afterOutcome:
      'Logs traceback with exception type only and returns flat "Internal server error (<TypeName>)"; _scoped_module_imports isolates sibling helpers per version; /health fails closed with 503 when no modules exist.',
    verifyCommand:
      'git -C stacksync-workflows-cdk apply --check ../patches/01-stacksync-workflows-cdk-privacy-health-isolation.patch && pytest -q',
    diff: `diff --git a/lib/stacksync_cdk/app.py b/lib/stacksync_cdk/app.py
index a16e727..42df0a0 100644
--- a/lib/stacksync_cdk/app.py
+++ b/lib/stacksync_cdk/app.py
@@ -27,7 +27,9 @@ import logging
 import os
 import re
 import sys
+from contextlib import contextmanager
 from dataclasses import asdict, dataclass
+import traceback
 from types import ModuleType
 from typing import Any, Callable
 
@@ -120,7 +122,7 @@ def _load_module_config(version_dir: str, unique: str) -> tuple[ModuleConfig, st
         config_module = _import_from_path(f"{unique}_config", config_path)
     except Exception as error:
         # The app keeps serving with the defaults, but /health answers 503 so a deploy never takes traffic with it
-        logging.getLogger(__name__).error("Could not load %s: %s", config_path, error)
+        logging.getLogger(__name__).error("Could not load %s: %s", config_path, type(error).__name__)
         return ModuleConfig(), type(error).__name__
     candidate = getattr(config_module, "CONFIG", None)
     return (candidate if isinstance(candidate, ModuleConfig) else ModuleConfig()), None
@@ -154,12 +156,35 @@ def _discover_modules(modules_dir: str) -> list[_DiscoveredModule]:
     return discovered
 
 
+@contextmanager
+def _scoped_module_imports(version_dir: str, unique: str):
+    """Isolate sibling helper imports per module version so v1 and v2 never shadow each other in sys.modules."""
+    abs_dir = os.path.abspath(version_dir)
+    saved_modules = dict(sys.modules)
+    sys.path.insert(0, abs_dir)
+    try:
+        yield
+    finally:
+        if abs_dir in sys.path:
+            sys.path.remove(abs_dir)
+        # Re-key any sibling module loaded from this version_dir under a version-scoped name
+        # so a later version with the same helper filename does not inherit an earlier version's module.
+        for mod_name in list(sys.modules.keys()):
+            if mod_name in saved_modules:
+                continue
+            mod = sys.modules.get(mod_name)
+            mod_file = getattr(mod, "__file__", None)
+            if mod_file and os.path.abspath(mod_file).startswith(abs_dir + os.sep):
+                sys.modules[f"__stacksync_scoped_{unique}__{mod_name}"] = sys.modules.pop(mod_name)
+
+
 def _load_handler(version_dir: str, kind: str, unique: str) -> Callable[..., Any] | None:
     """Import \`\`<kind>.py\`\` and return its \`\`<kind>\`\` handler function, if present."""
     path = os.path.join(version_dir, f"{kind}.py")
     if not os.path.isfile(path):
         return None
-    handler = getattr(_import_from_path(f"{unique}_{kind}", path), kind, None)
+    with _scoped_module_imports(version_dir, unique):
+        handler = getattr(_import_from_path(f"{unique}_{kind}", path), kind, None)
     return handler if callable(handler) else None
 
 
@@ -226,8 +251,11 @@ def _make_view(
         except ManagedError as error:
             return Response.error(error)
         except Exception as error:  # noqa: BLE001 - surfaced as a flat 500 envelope
-            current_app.logger.exception("Unhandled error in %s handler", kind)
-            return Response.error(error, status_code=500)
+            frames = "".join(traceback.format_tb(error.__traceback__))
+            current_app.logger.error(
+                "Unhandled %s in %s handler\\n%s", type(error).__name__, kind, frames
+            )
+            return Response.error(f"Internal server error ({type(error).__name__})", status_code=500)
 
     return view
 
@@ -238,9 +266,7 @@ def _register_module(
     prefix = f"/{module.module_type}/v{module.version}"
     unique = f"{module.module_type}_v{module.version}"
 
-    # Let handlers import sibling helper modules placed next to them.
-    if module.version_dir not in sys.path:
-        sys.path.insert(0, module.version_dir)
+    # Sibling helper modules are isolated per version directory inside _load_handler.
 
     # Each kind wraps its handler's return into the endpoint's response envelope.
     wrappers: dict[str, Callable[[Any], Any]] = {
@@ -386,6 +412,8 @@ def create_app(root: str | None = None) -> Flask:
         for module in modules
         if module.config_error
     ]
+    if not modules:
+        failed_checks.append({"check": "modules", "reason": "no module version discovered under modules/"})
 
     @app.get("/health")
     def health() -> Any:`,
  },
  {
    id: 'patch-02',
    filename: '02-workflows-cdk-sentry-url-scrub-py312.patch',
    repo: 'stacksyncdata/workflows-cdk',
    commit: '180cf7c',
    severity: 'critical',
    title: 'Sentry URL Credential/Fragment Scrubber & Python 3.12 importlib.metadata',
    summary:
      'Replaces deprecated pkg_resources (removed in Python 3.12+ default environments) with importlib.metadata, introduces sanitize_url() using urllib.parse.urlsplit/urlunsplit to strip user:pass@ userinfo, query strings, and #fragments from Sentry events/breadcrumbs, drops request headers/cookies/data/env/user, and normalizes /routes/ and /modules/ across POSIX and Windows.',
    filesChanged: ['src/workflows_cdk/core/cdk_version.py', 'src/workflows_cdk/core/sentry.py'],
    beforeOutcome:
      'ImportError on Python 3.12 without setuptools; naive .split("?")[0] leaks https://user:secret@host/path#access_token=... into Sentry events and breadcrumbs; request headers/cookies remain attached.',
    afterOutcome:
      'Zero setuptools dependency via importlib.metadata; sanitize_url() strips userinfo, query, and fragment across IPv4/IPv6/custom ports; request PII fields and user block defensively dropped.',
    verifyCommand:
      'git -C workflows-cdk apply --check ../patches/02-workflows-cdk-sentry-url-scrub-py312.patch && python -c "from workflows_cdk.core.sentry import sanitize_url; assert sanitize_url(\'https://admin:pw@api.x.io:8443/v1?k=1#tok\')==\'https://api.x.io:8443/v1\'"',
    diff: `diff --git a/src/workflows_cdk/core/cdk_version.py b/src/workflows_cdk/core/cdk_version.py
index 7c02ec7..d52c097 100644
--- a/src/workflows_cdk/core/cdk_version.py
+++ b/src/workflows_cdk/core/cdk_version.py
@@ -1,3 +1,6 @@
-import pkg_resources
-# Get CDK version
-CDK_VERSION = pkg_resources.get_distribution("workflows-cdk").version
+from importlib.metadata import PackageNotFoundError, version
+
+try:
+    CDK_VERSION = version("workflows-cdk")
+except PackageNotFoundError:
+    CDK_VERSION = "0.0.0-dev"
diff --git a/src/workflows_cdk/core/sentry.py b/src/workflows_cdk/core/sentry.py
index e9c8102..7b6ce32 100644
--- a/src/workflows_cdk/core/sentry.py
+++ b/src/workflows_cdk/core/sentry.py
@@ -4,6 +4,7 @@ Centralized Sentry error handling for the Workflows CDK.
 
 import os
 import traceback
+from urllib.parse import urlsplit, urlunsplit
 
 import requests
 import sentry_sdk
@@ -12,6 +13,30 @@ from sentry_sdk.consts import DEFAULT_OPTIONS
 from sentry_sdk.integrations.flask import FlaskIntegration
 
 
+
+
+def sanitize_url(raw_url: str) -> str:
+    """Keep scheme, host (without userinfo credentials), port and path; drop userinfo, query and fragment."""
+    text = str(raw_url or "")
+    if not text:
+        return "Unknown URL"
+    try:
+        parsed = urlsplit(text)
+        if not parsed.scheme and not parsed.netloc:
+            return text.split("?")[0].split("#")[0]
+        hostname = parsed.hostname or ""
+        if ":" in hostname and not hostname.startswith("["):
+            hostname = f"[{hostname}]"
+        try:
+            port = parsed.port
+        except ValueError:
+            port = None
+        netloc = f"{hostname}:{port}" if port is not None else hostname
+        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
+    except Exception:
+        return text.split("?")[0].split("#")[0]
+
+
 def append_external_request_info(event, hint):
     """Add external request information to the event."""
     try:
@@ -24,7 +49,7 @@ def append_external_request_info(event, hint):
                     event.setdefault("extra", {})
                     # Without the query string: its values can be credentials or customer data
                     event["extra"]["api_url"] = (
-                        response.url.split("?")[0] if hasattr(response, "url") else "Unknown URL"
+                        sanitize_url(response.url) if hasattr(response, "url") else "Unknown URL"
                     )
                     event["extra"]["http_status"] = response.status_code
                     # Never the response body or headers: they carry customer data and credentials
@@ -89,7 +114,7 @@ def scrub_breadcrumbs(event):
         breadcrumb_data = breadcrumb.get("data") or {}
         scrubbed_data = {key: breadcrumb_data[key] for key in SAFE_BREADCRUMB_DATA_KEYS if key in breadcrumb_data}
         if "url" in breadcrumb_data:
-            scrubbed_data["url"] = str(breadcrumb_data["url"]).split("?")[0]
+            scrubbed_data["url"] = sanitize_url(breadcrumb_data["url"])
         breadcrumb["data"] = scrubbed_data
 
 
@@ -130,13 +155,19 @@ def before_send(event, hint):
         event.setdefault("tags", {})
 
         # Extract request information if available
+        # Drop user identity fields defensively in case an older SDK or custom hook populated them
+        event.pop("user", None)
         request = event.get("request") or {}
         if request:
             # Add request method and URL
             event["tags"]["http_method"] = str(request.get("method", "unknown"))
-            # Without the query string: its values can be credentials or customer data
-            request["url"] = str(request.get("url", "unknown")).split("?")[0]
+            # Strip userinfo, query string and fragment: any of them can carry credentials or customer data
+            request["url"] = sanitize_url(request.get("url", "unknown"))
             request.pop("query_string", None)
+            request.pop("headers", None)
+            request.pop("cookies", None)
+            request.pop("data", None)
+            request.pop("env", None)
             event["tags"]["request_url"] = request["url"]
 
         # Extract route information from stack frames
@@ -151,10 +182,13 @@ def before_send(event, hint):
                 file_path = str(frame.get("filename", ""))
                 function_name = str(frame.get("function", ""))
 
-                # Extract module/route information
-                if "/routes/" in file_path:
-                    route_path = file_path.split("/routes/")[1].split(".")[0]
-                    event["tags"]["route_path"] = route_path
+                # Extract module/route information across both /routes/ and /modules/ (POSIX and Windows)
+                normalized_path = file_path.replace("\\\\", "/")
+                for marker in ("/routes/", "/modules/"):
+                    if marker in normalized_path:
+                        route_path = normalized_path.split(marker, 1)[1].split(".")[0]
+                        event["tags"]["route_path"] = route_path
+                        break
 
                 # Extract function information
                 if function_name:`,
  },
  {
    id: 'patch-03',
    filename: '03-skills-windows-posix-path-validator.patch',
    repo: 'stacksyncdata/skills',
    commit: 'a8ee793',
    severity: 'medium',
    title: 'Normalize Windows Backslashes to POSIX Paths in Skill File Validator',
    summary:
      'Normalizes displayPath() output in scripts/lib/skill-files.mjs by splitting on path.sep and joining with "/" so Windows contributors and CI runners emit deterministic POSIX paths matching Linux.',
    filesChanged: ['scripts/lib/skill-files.mjs'],
    beforeOutcome:
      'On Windows, displayPath() emits backslashes (skills\\salesforce\\SKILL.md), failing POSIX path assertions and producing platform-dependent validator output.',
    afterOutcome:
      'rel.split(sep).join("/") guarantees identical POSIX slash paths (skills/salesforce/SKILL.md) across Windows, macOS, and Linux.',
    verifyCommand:
      'git -C skills apply --check ../patches/03-skills-windows-posix-path-validator.patch && npm --prefix skills test',
    diff: `diff --git a/scripts/lib/skill-files.mjs b/scripts/lib/skill-files.mjs
index 4e96e22..cc15b5f 100644
--- a/scripts/lib/skill-files.mjs
+++ b/scripts/lib/skill-files.mjs
@@ -130,7 +130,8 @@ export function readJsonFile(filePath) {
 }
 
 export function displayPath(repositoryRoot, filePath) {
-  return relative(repositoryRoot, filePath) || basename(filePath);
+  const rel = relative(repositoryRoot, filePath) || basename(filePath);
+  return rel.split(sep).join('/');
 }
 
 export function isRunDirectly(moduleUrl) {`,
  },
];
