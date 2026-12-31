"""Security context catalog for rule descriptions, control rationale, and risk impact.

Every rule provides three distinct fields:
- ``description``: technical explanation of what the code or configuration does and which security boundary is missing.
- ``why``: why that security boundary exists and why post-hoc checks do not substitute for it.
- ``impact``: concrete attacker capability, system or data exposure, and why the risk is an operational concern.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleContext:
    description: str
    why: str
    impact: str


RULE_CATALOG: dict[str, RuleContext] = {
    "hardcoded-secret": RuleContext(
        description=(
            "A live-shaped API key, private key, password, or bearer token literal is embedded directly in a "
            "tracked source or configuration file instead of being injected at runtime from an external secret store."
        ),
        why=(
            "Source control replicates tracked files across developer workstations, CI runners, build artifacts, "
            "and git commit history, where file-level access controls and secret rotation cannot be enforced."
        ),
        impact=(
            "Anyone with read access to the repository, a leaked build archive, or git history can extract the "
            "credential and authenticate directly against the target service, impersonating the application or "
            "accessing protected data until the key is revoked at the issuer."
        ),
    ),
    "default-credential": RuleContext(
        description=(
            "An authentication or connection password is set in source to a well-known default value "
            "(such as admin, root, postgres, or passw0rd) rather than an externally provisioned secret."
        ),
        why=(
            "Well-known default credentials are included in automated credential-stuffing and service-scanning "
            "wordlists and offer zero entropy against unauthorized login attempts."
        ),
        impact=(
            "Any network peer or local caller that reaches the service before the credential is changed can "
            "authenticate immediately with full privileges of that account, exposing stored data or administrative controls."
        ),
    ),
    "credential-logged": RuleContext(
        description=(
            "A logging or console call writes a password, bearer token, API key, or secret variable directly "
            "into application output rather than recording a non-secret event identifier."
        ),
        why=(
            "Application logs are routinely shipped to centralized log aggregators, crash reports, CI transcripts, "
            "and support bundles that have much broader read permissions and longer retention than secret stores."
        ),
        impact=(
            "Operators, third-party log processors, or anyone reading exported diagnostics can replay the logged "
            "token or password to hijack active user sessions or authenticate to downstream APIs."
        ),
    ),
    "sql-unparameterized": RuleContext(
        description=(
            "A database query string is assembled dynamically via string concatenation, f-strings, or format "
            "interpolation instead of passing runtime values separately through bound query parameters."
        ),
        why=(
            "When values are concatenated into SQL text before parsing, the database engine cannot distinguish "
            "developer-authored SQL syntax from caller-supplied characters such as quotes, comments, or boolean operators."
        ),
        impact=(
            "If caller-influenced input reaches this statement, an attacker can alter query predicates to read "
            "unauthorized rows, modify or delete database records, or invoke database administrative functions."
        ),
    ),
    "sql-unparameterized:inconclusive": RuleContext(
        description=(
            "A database call builds its SQL statement through string interpolation or concatenation rather than "
            "bound parameters, and this line alone does not prove the interpolated value is a compile-time constant."
        ),
        why=(
            "Dynamic SQL assembly bypasses driver-level parameter binding; even if callers currently pass trusted "
            "strings, any future route or helper passing external input turns the statement into SQL injection."
        ),
        impact=(
            "If any upstream caller forwards user-controlled text into this query fragment, an attacker can break "
            "out of the intended SQL clause to read, alter, or delete database data."
        ),
    ),
    "nosql-unparameterized": RuleContext(
        description=(
            "A document-store query uses a dynamic $where expression or string-assembled filter with request "
            "or interpolated data instead of typed field operators."
        ),
        why=(
            "Operators such as $where evaluate query predicates inside the database's server-side script engine, "
            "allowing injected syntax or operators to change query logic."
        ),
        impact=(
            "A caller supplying crafted filter input can bypass authentication or tenant filters to dump collection "
            "records, trigger denial-of-service scans, or execute arbitrary expressions inside the database engine."
        ),
    ),
    "ldap-filter-assembled": RuleContext(
        description=(
            "An LDAP directory search filter is constructed by string concatenation or formatting without "
            "RFC 4515 filter-character escaping."
        ),
        why=(
            "Directory search filters treat parentheses, asterisks, and backslashes as boolean and wildcard "
            "operators unless untrusted input is escaped before insertion."
        ),
        impact=(
            "Crafted input can rewrite the LDAP filter tree to bypass authentication checks, enumerate directory "
            "users and group memberships, or disclose sensitive directory attributes."
        ),
    ),
    "template-from-string": RuleContext(
        description=(
            "A server-side template engine compiles and renders a runtime string rather than loading a static "
            "template file and passing dynamic values in the template context."
        ),
        why=(
            "Server-side template syntax exposes expression evaluation, object traversal, and helper invocation "
            "whenever caller-controlled text is compiled as template source."
        ),
        impact=(
            "Server-Side Template Injection (SSTI) allows an attacker who controls part of the template string "
            "to read application configuration and secrets or execute arbitrary code in the server process."
        ),
    ),
    "header-from-request": RuleContext(
        description=(
            "An HTTP response header is populated directly from request data without stripping CR/LF characters "
            "or validating against an explicit allow-list."
        ),
        why=(
            "HTTP headers delimit metadata and body boundaries; unvalidated header values can inject extra headers, "
            "override security directives, or poison downstream caches."
        ),
        impact=(
            "Attackers can inject arbitrary Set-Cookie or redirect headers, split HTTP responses on legacy proxies, "
            "or poison shared caches serving other users."
        ),
    ),
    "shell-command": RuleContext(
        description=(
            "An operating-system command string is assembled from variables and passed through a system shell "
            "(such as os.system, shell=True, child_process.exec, or sh -c) instead of passing an explicit argument array."
        ),
        why=(
            "Invoking a shell interprets metacharacters (;, |, &&, backticks, $()) before launching the target "
            "binary, allowing embedded delimiters in an argument to spawn additional commands."
        ),
        impact=(
            "Caller-controlled input reaching the command string enables arbitrary OS command execution under "
            "the application service account, exposing the host filesystem, environment secrets, and internal network."
        ),
    ),
    "shell-enabled": RuleContext(
        description=(
            "A subprocess invocation enables shell interpretation (such as shell=True, UseShellExecute, or sh -c) "
            "instead of executing the binary directly with an argument vector."
        ),
        why=(
            "Running commands through an intermediate shell exposes environment expansion, PATH hijacking, and "
            "shell metacharacter parsing that direct execve/ProcessBuilder calls avoid completely."
        ),
        impact=(
            "If any variable in the command or environment becomes caller-influenced, shell metacharacters can "
            "execute unintended OS commands with the privileges of the running process."
        ),
    ),
    "dynamic-eval": RuleContext(
        description=(
            "Runtime code compilation or evaluation (eval, exec, new Function, or shell eval) is invoked on a "
            "non-literal value rather than parsing structured data safely."
        ),
        why=(
            "Dynamic evaluators execute arbitrary expressions and statements with full access to the current "
            "runtime scope, imports, and process credentials."
        ),
        impact=(
            "Any caller able to influence the evaluated string gains arbitrary code execution inside the "
            "application process, compromising secrets, data integrity, and host availability."
        ),
    ),
    "html-parsed-from-string": RuleContext(
        description=(
            "Dynamic text is passed into an HTML parser sink (innerHTML, document.write, insertAdjacentHTML, "
            "dangerouslySetInnerHTML, v-html, or trust-bypass APIs) instead of safe DOM text assignment."
        ),
        why=(
            "HTML sinks parse angle brackets, event attributes, and script elements as executable markup rather "
            "than inert character text, bypassing framework auto-escaping."
        ),
        impact=(
            "Cross-Site Scripting (XSS) allows an attacker who controls part of the rendered string to run "
            "arbitrary JavaScript in victims' browsers, steal session state, or perform actions as the signed-in user."
        ),
    ),
    "unsafe-deserialization": RuleContext(
        description=(
            "This line passes data into an object-constructing deserializer (such as pickle, Marshal, "
            "BinaryFormatter, ObjectInputStream, jsonpickle, or yaml.load without SafeLoader) rather than a "
            "data-only parser, allowing type tags in the input stream to instantiate arbitrary runtime classes."
        ),
        why=(
            "Object deserializers invoke class constructors, __reduce__ hooks, or gadget chains *during* decoding, "
            "so type checks or schema validation performed after the call run too late to stop execution."
        ),
        impact=(
            "An attacker who supplies or modifies the serialized stream can achieve remote code execution (RCE) "
            "in the application process, read secrets from process memory, or crash the service via crafted object graphs."
        ),
    ),
    "tls-verify-disabled": RuleContext(
        description=(
            "An outbound TLS or HTTPS client explicitly disables X.509 certificate or hostname verification "
            "(such as verify=False, rejectUnauthorized: false, InsecureSkipVerify: true, or CURLOPT_SSL_VERIFYPEER=0)."
        ),
        why=(
            "Encryption without certificate validation protects against passive eavesdropping only; the client "
            "cannot verify whether it is talking to the real server or an active network intermediary."
        ),
        impact=(
            "An on-path attacker on the local network, cloud VPC, DNS path, or proxy tier can present a self-signed "
            "certificate to intercept API keys, bearer tokens, and confidential payloads or inject forged responses."
        ),
    ),
    "unsafe-libc": RuleContext(
        description=(
            "A C/C++ call uses an unbounded string or scan API (gets, strcpy, strcat, sprintf, or scanf with %s) "
            "that does not take the destination capacity as an enforceable bound."
        ),
        why=(
            "These APIs write until a NUL or until the format consumes input, so an oversized source overflows "
            "adjacent stack or heap memory without a size check the compiler can prove."
        ),
        impact=(
            "A long input or peripheral payload can corrupt return addresses and locals, causing crashes or "
            "reliable control-flow hijack on the device or host process."
        ),
    ),
    "buffer-overflow-risk": RuleContext(
        description=(
            "A fixed stack buffer is paired with a write, read, memcpy, or I2C/SPI/HAL block-transfer length "
            "that is larger than the declared array size."
        ),
        why=(
            "Block-read and copy APIs trust the length argument; when it exceeds sizeof(destination) they "
            "write past the array into neighboring stack frames."
        ),
        impact=(
            "A malicious or buggy device response can smash the stack, leak adjacent secrets, or divert "
            "execution on embedded and host C/C++ targets."
        ),
    ),
    "uninitialized-local": RuleContext(
        description=(
            "A scalar local is declared without an initializer and is read before any assignment is visible "
            "in the translation unit window Silent Blue examined."
        ),
        why=(
            "Automatic storage holds indeterminate contents until written; reading it yields a garbage value "
            "that later length, index, or status checks cannot trust."
        ),
        impact=(
            "Uninitialized lengths, statuses, or pointers can trigger out-of-bounds access, failed security "
            "checks that appear to pass, or non-deterministic device behavior that is hard to reproduce."
        ),
    ),
    "uninitialized-local:inconclusive": RuleContext(
        description=(
            "A scalar local is declared without an initializer and appears to be read before assignment, "
            "but the file window does not prove every path."
        ),
        why=(
            "Cross-function initialization or macros may assign the value outside the shown lines; the row "
            "stays unsettled until a definite initializer or assignment is cited."
        ),
        impact=(
            "If the local is truly unread-before-write on a hot path, the process may act on stack garbage "
            "and open a memory-safety failure."
        ),
    ),
    "debug-enabled": RuleContext(
        description=(
            "A shared application configuration file enables framework debug mode by default rather than "
            "defaulting to false and restricting debug overrides to untracked local environments."
        ),
        why=(
            "Framework debug modes render detailed stack traces, local variables, configuration dumps, and in "
            "some frameworks interactive debug consoles on unhandled exceptions."
        ),
        impact=(
            "If deployed with this configuration, error responses can leak internal file paths, database queries, "
            "secret environment values, or expose an interactive debugger to remote callers."
        ),
    ),
    "cors-wildcard": RuleContext(
        description=(
            "Cross-Origin Resource Sharing (CORS) configuration permits every browser origin ('*' or "
            "CORS_ORIGIN_ALLOW_ALL=True) instead of an explicit allow-list of trusted origins."
        ),
        why=(
            "The browser Same-Origin Policy blocks untrusted sites from reading API responses unless the server "
            "explicitly relaxes isolation via Access-Control-Allow-Origin."
        ),
        impact=(
            "Scripts running on any third-party or malicious website visited by a user can issue cross-origin "
            "requests and read sensitive responses exposed under this wildcard policy."
        ),
    ),
    "token-in-web-storage": RuleContext(
        description=(
            "An authentication token, JWT, API key, or session secret is written to browser localStorage or "
            "sessionStorage instead of an HttpOnly, Secure cookie."
        ),
        why=(
            "Unlike HttpOnly cookies, Web Storage is readable synchronously by any JavaScript executing in the "
            "page origin, including third-party dependencies, browser extensions, or injected scripts."
        ),
        impact=(
            "Any XSS sink or compromised client-side script in the origin can exfiltrate the stored bearer token "
            "and replay it from an external machine to take over the user's account."
        ),
    ),
    "path-from-request": RuleContext(
        description=(
            "A filesystem read, write, or file-serving call constructs its target path directly from request "
            "parameters without canonicalizing the result and verifying containment inside a fixed base directory."
        ),
        why=(
            "Path joins such as os.path.join or path.join honor '..' traversal segments or leading slashes, "
            "escaping the intended directory unless the resolved path is checked against the root."
        ),
        impact=(
            "Path traversal allows a remote caller to read sensitive configuration files, source code, or "
            "credentials outside the intended folder—or overwrite application files when used on a write path."
        ),
    ),
    "request-url-from-input": RuleContext(
        description=(
            "A server-side HTTP client fetches a URL supplied by or assembled from caller request data without "
            "enforcing an explicit scheme, host, and IP-range allow-list."
        ),
        why=(
            "The application server runs inside a trusted network perimeter and cloud IAM context that external "
            "callers cannot reach directly from the internet."
        ),
        impact=(
            "Server-Side Request Forgery (SSRF) lets a caller pivot through the server to query cloud instance "
            "metadata endpoints (169.254.169.254) for IAM credentials, scan internal services, or invoke unauthenticated internal APIs."
        ),
    ),
    "redirect-from-request": RuleContext(
        description=(
            "An HTTP redirect target is taken directly from request input without restricting destinations to "
            "relative application paths on an explicit allow-list."
        ),
        why=(
            "Users and OAuth/login flows trust links starting on the application's domain; an unvalidated redirect "
            "forwards browsers—and sometimes URL-fragment tokens—to attacker-controlled hosts."
        ),
        impact=(
            "Open redirects enable convincing credential-phishing links under the application's trusted domain "
            "and can leak authorization codes or referrer state to external servers."
        ),
    ),
    "weak-password-hash": RuleContext(
        description=(
            "A password or secret value is hashed with a fast general-purpose digest (MD5 or SHA-1) instead of "
            "a salted, memory-hard or work-factor password hashing function."
        ),
        why=(
            "MD5 and SHA-1 are designed for high throughput and lack configurable work factors, allowing commodity "
            "GPUs to test billions of candidate passwords per second."
        ),
        impact=(
            "If password hashes are exposed through a backup leak, SQL injection, or log disclosure, attackers can "
            "recover plaintext user passwords rapidly offline and compromise accounts."
        ),
    ),
    "weak-token-random": RuleContext(
        description=(
            "A security token, session identifier, reset code, or secret is generated with a non-cryptographic "
            "PRNG (such as random.random, Math.random, or rand()) instead of the operating system CSPRNG."
        ),
        why=(
            "Non-cryptographic PRNGs optimize for statistical distribution rather than unpredictability; their "
            "internal state can be reconstructed from a small sample of observed outputs or timestamps."
        ),
        impact=(
            "An attacker who observes or requests several tokens can predict past or future session identifiers "
            "and password-reset codes to hijack other users' accounts without authentication."
        ),
    ),
    "weak-cipher": RuleContext(
        description=(
            "Symmetric encryption selects an unauthenticated or deprecated cipher mode (ECB, DES, RC4, or "
            "Blowfish) instead of a modern AEAD construction such as AES-GCM or ChaCha20-Poly1305."
        ),
        why=(
            "ECB leaks plaintext block patterns, DES/RC4 have broken key sizes or keystream biases, and "
            "unauthenticated ciphers allow bit-flipping or padding-oracle attacks without detection."
        ),
        impact=(
            "Attackers who capture or modify ciphertexts can infer repeated plaintext blocks, recover encrypted "
            "data, or forge modified ciphertexts that the application accepts as authentic."
        ),
    ),
    "jwt-verify-disabled": RuleContext(
        description=(
            "JWT decoding disables cryptographic signature verification (verify=False / verify_signature=False) "
            "or permits the unsigned 'none' algorithm."
        ),
        why=(
            "A JSON Web Token's payload is merely Base64URL-encoded JSON; cryptographic signature verification "
            "is the sole mechanism proving the claims were issued by a trusted authority."
        ),
        impact=(
            "Any caller can forge arbitrary JWT claims—such as admin roles, user IDs, or tenant scopes—and "
            "authenticate as any user without possessing the signing key."
        ),
    ),
    "object-id-without-owner": RuleContext(
        description=(
            "A handler loads a database or ORM object using an identifier taken from the request "
            "and does not show an owner, tenant, or caller comparison nearby."
        ),
        why=(
            "Without an ownership check, any authenticated (or anonymous) caller who can guess or "
            "enumerate ids can read or change another user's record (IDOR)."
        ),
        impact=(
            "Attackers can access or modify other tenants' data, escalate privileges within the app, "
            "or exfiltrate records that authorization was meant to isolate."
        ),
    ),
    "idor-missing-owner-check": RuleContext(
        description="A caller-supplied identifier reaches a record with no ownership check on the request path.",
        why=(
            "Signing in proves who the caller is. Each lookup still has to prove that this caller may use "
            "this record, or changing the identifier reaches someone else's data (IDOR)."
        ),
        impact="A caller can read, change, or delete records that belong to other users or tenants.",
    ),
    "request-reaches-code-execution": RuleContext(
        description=(
            "Caller data from an entry point reaches a sink that executes code, a shell command, "
            "unsafe deserialized objects, or a template compiled from a string."
        ),
        why=(
            "Authentication decides who may call the route. Execution decides what that caller can run. "
            "A path name, a sandbox, or an internal network does not replace either check."
        ),
        impact=(
            "An unauthenticated caller who can supply the executed value gains remote code execution. "
            "An authenticated caller who can still supply that value can run code with the service account."
        ),
    ),
    "endpoint-missing-auth": RuleContext(
        description="An entry point that reaches application data has no authentication check.",
        why="Every route, callback, and socket can be called directly, so each one needs a server-side check.",
        impact="Anyone who can reach the service can use this entry point and the data or actions behind it.",
    ),
    "auth-enforced-in-ui-only": RuleContext(
        description="A login controls what the interface shows, but the server handler does not check the caller.",
        why="Hiding a screen does not protect the handler behind it. Callers can send requests to the handler directly.",
        impact="Anyone who can reach the service can skip the login and use the handler and its data.",
    ),
    "app-auth-not-found": RuleContext(
        description="Entry points reach application data and no authentication was found in the repository.",
        why="If no gateway or proxy in front of the application authenticates callers, these entry points are open.",
        impact="Without an external control, anyone with network access can use the application and its data.",
    ),
    "auth-fails-open": RuleContext(
        description="An authentication check allows access when it errors or its configuration is missing.",
        why="An access check should deny by default. Otherwise one mistake in configuration or one fault disables it.",
        impact="Callers get through without valid credentials for as long as that condition lasts.",
    ),
    "identity-from-request": RuleContext(
        description="The caller's identity or role is read from a value the caller supplies.",
        why="Identity has to come from a verified session or signed token. Callers can set headers and parameters freely.",
        impact="A caller can act as another user or grant themselves a higher privilege.",
    ),
    "retrieval-without-owner-scope": RuleContext(
        description="A search over stored user content is not limited to the caller or tenant.",
        why=(
            "Similarity and text search return the closest matches in the whole store. Without an owner filter, "
            "those matches include what other users submitted."
        ),
        impact="One user's questions, messages, or documents are shown to other users or passed into their model context.",
    ),
    "framework-authz-disabled": RuleContext(
        description=(
            "A framework setting turns off authentication or authorization for a controller or route "
            "(empty permission classes, permitAll, skip_before_action :authenticate, $fillable=['*'], "
            "AllowAnonymous, and similar)."
        ),
        why=(
            "These flags intentionally bypass the framework's default access gate, so route handlers "
            "run without the usual identity or permission checks."
        ),
        impact=(
            "Sensitive endpoints become reachable without login or with overly broad mass-assignment, "
            "enabling privilege escalation and unauthorized data changes."
        ),
    ),
    "non-constant-time-compare": RuleContext(
        description=(
            "A password, token, signature, or other secret is compared with ==, ===, or equals "
            "instead of a constant-time comparison helper."
        ),
        why=(
            "Ordinary equality short-circuits on the first differing byte, leaking timing that can "
            "be used to recover secrets byte-by-byte over the network."
        ),
        impact=(
            "Remote attackers can statistically recover session tokens, API keys, or password hashes "
            "used in direct comparisons."
        ),
    ),
    "static-crypto-iv": RuleContext(
        description=(
            "An encryption IV or nonce is assigned a fixed zeroed value instead of a fresh random value "
            "per message."
        ),
        why=(
            "Reused or predictable IVs break semantic security for CBC/CTR/GCM-style modes and can "
            "leak plaintext relationships."
        ),
        impact=(
            "Ciphertexts become malleable or distinguishable, enabling plaintext recovery or forgery "
            "against stored or transmitted encrypted data."
        ),
    ),
    "jwt-alg-key-mismatch": RuleContext(
        description=(
            "A JWT verify/decode call lists an HMAC algorithm (HS*) while also referencing public or "
            "RSA key material on the same call."
        ),
        why=(
            "Algorithm confusion attacks treat a public key as an HMAC secret when HS* is accepted, "
            "so attackers can forge tokens with the published key."
        ),
        impact=(
            "Forged JWTs can impersonate any user or service the verifier trusts until the algorithm "
            "set is corrected."
        ),
    ),
    "format-string": RuleContext(
        description=(
            "A printf-family call uses a non-literal format argument, so caller-controlled data can "
            "supply conversion specifiers."
        ),
        why=(
            "Format strings with %n/%s/%x let attackers write to memory or leak stack contents when "
            "the format is not a fixed compile-time string."
        ),
        impact=(
            "Exploitable format-string bugs lead to information disclosure or arbitrary memory writes "
            "and often full process compromise."
        ),
    ),
    "prototype-pollution": RuleContext(
        description=(
            "Untrusted request data is written into Object.prototype (via __proto__/constructor.prototype) "
            "or deep-merged into a shared object without stripping prototype keys."
        ),
        why=(
            "Polluting Object.prototype changes default property lookup for every object in the process, "
            "so later security checks and merges inherit attacker-controlled values."
        ),
        impact=(
            "Attackers can bypass authz flags, inject unexpected options into libraries, or escalate to "
            "remote code execution when a polluted property reaches a dangerous sink."
        ),
    ),
    "xxe-parser-unsafe": RuleContext(
        description=(
            "An XML parser is created or used with external entity / DTD resolution enabled "
            "(or without a hardened XML stack such as defusedxml)."
        ),
        why=(
            "XXE lets a document reference external files or URLs during parse, before application logic "
            "sees the resulting tree."
        ),
        impact=(
            "A crafted XML payload can read local files, hit internal HTTP services (SSRF), or exhaust "
            "parser resources (billion laughs)."
        ),
    ),
    "cookie-samesite-missing": RuleContext(
        description=(
            "A session cookie is set without an explicit SameSite attribute (Strict or Lax), "
            "or uses SameSite=None without Secure."
        ),
        why=(
            "Without SameSite, browsers may attach the cookie on cross-site requests, undermining CSRF "
            "defenses that assume cookies are same-site only."
        ),
        impact=(
            "Cross-site pages can trigger state-changing requests that include the victim session cookie, "
            "enabling CSRF against authenticated endpoints."
        ),
    ),
    "container-runs-as-root": RuleContext(
        description="A Dockerfile sets USER root for the runtime process instead of a non-privileged user.",
        why=(
            "Containers that run as UID 0 give a breakout or RCE path the same privileges as root on many "
            "host configurations."
        ),
        impact=(
            "Compromise of the application process more readily becomes host or cluster compromise when "
            "the container identity is root."
        ),
    ),
    "container-privileged": RuleContext(
        description="A Compose (or similar) service enables privileged: true for a container.",
        why=(
            "Privileged mode disables most container isolation and exposes host devices to the workload."
        ),
        impact=(
            "Any code execution inside the service can remount host filesystems, load kernel modules, or "
            "escape to the node."
        ),
    ),
    "workflow-action-unpinned": RuleContext(
        description=(
            "A GitHub Actions workflow references a third-party Action at main, master, or HEAD instead of "
            "a full commit SHA."
        ),
        why=(
            "Mutable refs let the Action publisher (or an account takeover) change the code that runs in "
            "your CI without a repository change you review."
        ),
        impact=(
            "A malicious Action update can steal repository secrets, push trojan commits, or poison build "
            "artifacts used in production."
        ),
    ),
    "workflow-run-trigger": RuleContext(
        description=(
            "A workflow uses the workflow_run trigger, which can process artifacts or results produced by "
            "other workflows."
        ),
        why=(
            "workflow_run often runs with elevated secrets and can be influenced by untrusted workflow "
            "outputs if isolation is incomplete."
        ),
        impact=(
            "An attacker who can influence a prerequisite workflow may escalate into a privileged "
            "workflow_run job and exfiltrate secrets."
        ),
    ),
    "cookie-flag-disabled": RuleContext(
        description=(
            "A session or authentication cookie explicitly sets HttpOnly or Secure to false, disabling browser "
            "transport or script-isolation protections."
        ),
        why=(
            "Without Secure, browsers transmit cookies over cleartext HTTP requests; without HttpOnly, page "
            "JavaScript can read the cookie directly via document.cookie."
        ),
        impact=(
            "Session cookies can be intercepted on untrusted networks via cleartext HTTP requests or stolen "
            "by malicious client-side scripts to hijack authenticated user sessions."
        ),
    ),
    "csrf-disabled": RuleContext(
        description=(
            "Cross-Site Request Forgery (CSRF) protection is explicitly disabled for a route or application "
            "(such as @csrf_exempt, csrf().disable(), or WTF_CSRF_ENABLED=False)."
        ),
        why=(
            "Browsers automatically attach session cookies to cross-site requests unless an unpredictable "
            "anti-CSRF token or strict SameSite policy proves the request originated from the application UI."
        ),
        impact=(
            "A malicious third-party page visited by a signed-in user can silently trigger state-changing "
            "requests (such as account edits, transfers, or privilege changes) using the victim's active session."
        ),
    ),
    "request-body-expanded": RuleContext(
        description=(
            "A database model create, update, or object assignment expands the raw request body directly into "
            "model attributes instead of copying an explicit allow-list of user-editable fields."
        ),
        why=(
            "ORM models frequently store internal privilege, billing, tenant, or ownership attributes alongside "
            "public profile fields."
        ),
        impact=(
            "Mass assignment (over-posting) lets a caller inject privileged fields—such as role, is_admin, "
            "owner_id, or account balance—directly in the JSON payload to escalate privileges or tamper with records."
        ),
    ),
    "rate-limit-disabled": RuleContext(
        description=(
            "Request throttling is explicitly disabled or exempted (@limiter.exempt, RATELIMIT_ENABLED=False, "
            "or max: 0) rather than enforcing bounded request rates."
        ),
        why=(
            "Authentication, password-reset, signup, and compute-heavy endpoints rely on rate limits to bound "
            "automated credential guessing and resource consumption."
        ),
        impact=(
            "Attackers can run high-volume credential-stuffing or brute-force attacks without throttling, or "
            "exhaust worker pools and downstream API quotas to cause denial of service."
        ),
    ),
    "security-header-disabled": RuleContext(
        description=(
            "Application configuration sets a wildcard host allow-list (ALLOWED_HOSTS=['*']) or disables browser "
            "security headers or secure-cookie flags (CSP, frameguard, HSTS, or SSL redirect)."
        ),
        why=(
            "Host validation and browser security headers prevent Host-header cache/reset poisoning, clickjacking "
            "frames, protocol downgrade attacks, and content-type sniffing."
        ),
        impact=(
            "Callers can supply spoofed Host headers to poison password-reset links or caches, embed the UI in "
            "clickjacking iframes, or downgrade client connections to cleartext HTTP."
        ),
    ),
    "logging-disabled": RuleContext(
        description=(
            "Application code disables logging globally or turns off a logger instance (logging.disable or "
            "logger.disabled = True), suppressing security and operational telemetry."
        ),
        why=(
            "Audit logs of authentication failures, authorization denials, and unexpected errors are essential "
            "for intrusion detection and post-incident forensics."
        ),
        impact=(
            "Unauthorized access attempts, brute-force campaigns, or runtime exploitation go unrecorded, leaving "
            "responders unable to detect active abuse or reconstruct an incident timeline."
        ),
    ),
    "dependency-unpinned": RuleContext(
        description=(
            "An active dependency manifest declares a package with no version constraint, a wildcard ('*' or "
            "'latest'), or an open-ended lower bound with no lockfile in that directory."
        ),
        why=(
            "Floating dependency specifiers resolve whichever upstream version is newest at build time rather "
            "than a reviewed, reproducible artifact."
        ),
        impact=(
            "Builds are non-reproducible and can silently pull a newly published, breaking, or supply-chain-"
            "compromised package release into production without code review."
        ),
    ),
    "dependency-cleartext": RuleContext(
        description=(
            "A package manifest or pip configuration fetches dependencies over cleartext HTTP or bypasses "
            "TLS verification with --trusted-host."
        ),
        why=(
            "Package installation executes setup hooks or links downloaded libraries directly into the application "
            "runtime; TLS verification is required to authenticate the package index."
        ),
        impact=(
            "A network intermediary between CI/build hosts and the registry can substitute a trojanized package "
            "archive in transit, achieving arbitrary code execution during build and in deployed artifacts."
        ),
    ),
    "install-verification-disabled": RuleContext(
        description=(
            "A build script, Dockerfile, workflow, or package-manager config disables TLS certificate checks "
            "during package or artifact installation (--trusted-host, strict-ssl=false, NODE_TLS_REJECT_UNAUTHORIZED=0, "
            "curl -k, or wget --no-check-certificate)."
        ),
        why=(
            "Disabling certificate verification during installation trusts any network endpoint claiming to be "
            "the artifact server without cryptographic proof of identity."
        ),
        impact=(
            "An attacker on the build or container network path can tamper with downloaded packages or binaries, "
            "injecting malicious code directly into container images or build environments."
        ),
    ),
    "ca-bundle-missing": RuleContext(
        description=(
            "An install or runtime TLS setting points to a relative CA bundle file path that does not exist "
            "anywhere in the repository."
        ),
        why=(
            "Referencing a missing certificate bundle causes deterministic TLS verification failures or tempts "
            "operators to disable verification as a workaround."
        ),
        impact=(
            "Builds or outbound HTTPS calls fail unexpectedly when the missing CA file is referenced, or risk "
            "unsafe TLS workarounds during deployment."
        ),
    ),
    "piped-download": RuleContext(
        description=(
            "A remote script is downloaded with curl, wget, or Invoke-WebRequest and piped directly into a shell "
            "(sh, bash, or Invoke-Expression) without verifying a cryptographic digest first."
        ),
        why=(
            "Piping an HTTP stream straight into a shell begins executing commands before the download finishes "
            "and without checking that the script bytes match a reviewed checksum."
        ),
        impact=(
            "If the remote server, CDN, or DNS record is compromised—or a truncated response changes script "
            "control flow—arbitrary attacker commands execute immediately in the build or host environment."
        ),
    ),
    "workflow-permissions-wide": RuleContext(
        description=(
            "A GitHub Actions workflow runs on pull_request_target or grants broad write-all GITHUB_TOKEN "
            "permissions instead of scoping minimal per-job permissions."
        ),
        why=(
            "pull_request_target executes in the base repository context with access to repository secrets and "
            "write tokens even when triggered by an untrusted fork, and write-all grants maximum token scope."
        ),
        impact=(
            "If any workflow step checks out or executes code/scripts from an untrusted pull request or compromised "
            "action, an attacker can push malicious code to protected branches, tamper with releases, or exfiltrate CI secrets."
        ),
    ),
    "deploy-origin-public": RuleContext(
        description=(
            "Deployment configuration or live account state exposes the application origin directly on a public "
            "network interface without an edge reverse proxy, ingress controller, or load balancer in front of it."
        ),
        why=(
            "Direct-to-origin exposure bypasses centralized TLS termination, request normalization, rate limiting, "
            "and WAF filtering enforced at the edge tier."
        ),
        impact=(
            "External attackers can send malformed HTTP traffic, slowloris/volumetric floods, or exploit requests "
            "directly to the application runtime, bypassing edge security controls entirely."
        ),
    ),
    "deploy-listener-cleartext": RuleContext(
        description=(
            "A public listener accepts cleartext HTTP traffic without terminating HTTPS or issuing an immediate "
            "HTTPS redirect."
        ),
        why=(
            "Unencrypted HTTP exposes request headers, cookies, credentials, and response bodies in plaintext "
            "across every router and Wi-Fi hop between client and server."
        ),
        impact=(
            "Network eavesdroppers or active intermediaries can read session cookies and credentials or inject "
            "malicious scripts into cleartext HTTP responses."
        ),
    ),
    "deploy-waf-unattached": RuleContext(
        description=(
            "A public edge listener or ingress is configured without an attached Web Application Firewall (WAF) policy."
        ),
        why=(
            "An edge WAF provides defense-in-depth inspection, virtual patching, and automated bot/flood filtering "
            "before traffic reaches application workers."
        ),
        impact=(
            "Automated scanner traffic, volumetric L7 floods, and known exploit patterns reach application "
            "handlers directly with no edge filtering or centralized request logging."
        ),
    ),
    "deploy-forwarded-header": RuleContext(
        description=(
            "Reverse-proxy configuration forwards the client-supplied $http_x_forwarded_for header verbatim "
            "instead of deriving client identity from the peer socket address ($remote_addr)."
        ),
        why=(
            "Downstream applications rely on X-Forwarded-For for IP-based rate limiting, allow-lists, audit logs, "
            "and geo/fraud controls."
        ),
        impact=(
            "Any external client can send a spoofed X-Forwarded-For header to bypass IP rate limits, impersonate "
            "trusted internal IP ranges, or forge source IP addresses in security audit logs."
        ),
    ),
    "deploy-admin-exposed": RuleContext(
        description=(
            "Infrastructure rules or container port mappings publish an administrative or database port "
            "(such as SSH 22, RDP 3389, PostgreSQL 5432, MySQL 3306, Redis 6379, or MongoDB 27017) to 0.0.0.0/0 or ::/0."
        ),
        why=(
            "Administrative daemons and data stores are designed for private VPC/VPN access rather than direct "
            "internet exposure."
        ),
        impact=(
            "Internet-wide scanners can reach the management or database port directly to launch brute-force "
            "attacks, exploit protocol vulnerabilities, or access unauthenticated data stores."
        ),
    ),
    "deploy-certificate-untrusted": RuleContext(
        description=(
            "The TLS certificate presented by the live endpoint failed X.509 trust-chain verification."
        ),
        why=(
            "Clients rely on publicly trusted CA chains to confirm endpoint authenticity during TLS handshakes."
        ),
        impact=(
            "Strict API clients fail closed, and users conditioned to click through certificate warnings become "
            "vulnerable to active man-in-the-middle interception."
        ),
    ),
    "deploy-certificate-name": RuleContext(
        description=(
            "The live TLS certificate's Subject Alternative Names (SANs) do not match the requested hostname."
        ),
        why=(
            "Hostname verification ensures a valid certificate issued for another domain cannot be used to "
            "impersonate this service."
        ),
        impact=(
            "TLS clients reject connections due to hostname mismatch, or traffic is being routed to the wrong "
            "backend endpoint."
        ),
    ),
    "deploy-certificate-expiring": RuleContext(
        description=(
            "The TLS certificate served by the live endpoint is expired or within 14 days of expiration."
        ),
        why=(
            "Expired certificates break automated client TLS validation and force emergency credential changes."
        ),
        impact=(
            "Browsers, webhooks, and SDK clients will refuse HTTPS connections once the certificate passes its "
            "notAfter timestamp, causing service outage."
        ),
    ),
    "deploy-cookie-flags": RuleContext(
        description=(
            "A live Set-Cookie header returned by the endpoint omits Secure or HttpOnly protection flags."
        ),
        why=(
            "Cookie attributes set on the HTTP response govern whether browsers expose session identifiers to "
            "cleartext requests or page scripts."
        ),
        impact=(
            "Missing Secure exposes cookies over HTTP downgrade requests; missing HttpOnly allows XSS payloads "
            "to steal active session identifiers via document.cookie."
        ),
    ),
    "deploy-hsts-missing": RuleContext(
        description=(
            "The live HTTPS response omits the Strict-Transport-Security (HSTS) response header."
        ),
        why=(
            "Without HSTS, browsers permit initial HTTP requests before following redirects, leaving a window "
            "for SSL-stripping attacks on untrusted networks."
        ),
        impact=(
            "An attacker on a shared network can intercept a user's initial http:// navigation and prevent the "
            "upgrade to HTTPS, reading or modifying traffic in plaintext."
        ),
    ),
    "deploy-content-type-options": RuleContext(
        description=(
            "The live HTTP response omits X-Content-Type-Options: nosniff."
        ),
        why=(
            "Without nosniff, browsers may MIME-sniff user-supplied uploads or API responses and interpret them "
            "as executable HTML or scripts despite a non-HTML Content-Type."
        ),
        impact=(
            "Stored uploads or text responses containing HTML/JS bytes can be sniffed and executed in the "
            "application's origin."
        ),
    ),
    "deploy-frame-options": RuleContext(
        description=(
            "The live HTTP response omits both X-Frame-Options and a Content-Security-Policy frame-ancestors directive."
        ),
        why=(
            "Frame-ancestor policies instruct browsers not to render authenticated pages inside third-party iframes."
        ),
        impact=(
            "Clickjacking pages on external domains can overlay transparent iframes of this UI to trick signed-in "
            "users into clicking state-changing buttons."
        ),
    ),
}


def rule_context(rule_id: str, *, verdict: str = "") -> RuleContext | None:
    """Return rich security context for a built-in rule id, if defined."""

    if rule_id == "sql-unparameterized" and verdict == "inconclusive":
        return RULE_CATALOG.get("sql-unparameterized:inconclusive") or RULE_CATALOG.get(rule_id)
    return RULE_CATALOG.get(rule_id)
