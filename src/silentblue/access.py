"""Access-control checks over every entry point in the inventory.

Three questions are asked of each request path, whatever the framework:
is the caller authenticated, may this caller touch this record, and does a
search over stored user content stay inside what the caller may see.
"""

from __future__ import annotations

import ast
import hashlib
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

from silentblue.entrypoints import JS_EXTS, Entry, Func, Inventory, Ref, build_inventory, read_sources
from silentblue.models import AccessCoverage, AccessEntry, Finding, ScopeConfig
from silentblue.redact import redact
from silentblue.roles import classify_role, load_gitattributes

AUTH_MISSING = "endpoint-missing-auth"
AUTH_UI_ONLY = "auth-enforced-in-ui-only"
AUTH_ABSENT = "app-auth-not-found"
AUTH_FAIL_OPEN = "auth-fails-open"
IDENTITY_SPOOF = "identity-from-request"
IDOR = "idor-missing-owner-check"
LEGACY_IDOR = "object-id-without-owner"
RETRIEVAL = "retrieval-without-owner-scope"

ACCESS_RULES = frozenset({AUTH_MISSING, AUTH_UI_ONLY, AUTH_ABSENT, AUTH_FAIL_OPEN, IDENTITY_SPOOF, IDOR, RETRIEVAL})
MODEL_ACCESS_RULES = frozenset({"assessment-auth-bypass", "assessment-idor", "assessment-data-exposure"})
SUPPORTED_EXTS = (".py", *JS_EXTS)

_MAX_DEPTH = 3
_MAX_VISITS = 40

# ------------------------------------------------------------------ vocabulary

_GUARD_NAME = re.compile(
    r"(?i)(?:^|[^a-z])(?:auth|authn|authz|oauth2?|jwt|bearer|login|logged|signed|session_required|protect|protected|"
    r"guard|secure|secured|is_?authenticated|authenticated|authenticate|authentication|authori[sz]e[d]?|"
    r"requires?_?(?:auth|user|login|admin|role|perm|scope|token|key|api|session)|verify_?(?:token|jwt|user|key|api|session|auth|bearer|signature)|"
    r"check_?(?:auth|token|jwt|user|key|api|session|perm|login)|validate_?(?:token|jwt|api|key|session|user)|"
    r"get_?(?:current|authenticated|active|logged)|current_?(?:active_?)?user|active_?user|api_?key|apikey|admin|staff|superuser|"
    r"roles?_?(?:required|accepted|allowed)|permission|permissions|has_?perm|ensure_?(?:auth|logged|user|admin)|"
    r"with_?auth|clerk|passport|token_?required|user_?passes_?test|access_?required|restrict|private|scopes?)"
)
_NOT_GUARD = re.compile(
    r"(?i)csrf|cors|rate|limit|throttl|helmet|morgan|body_?parser|json\(\)|urlencoded|cookie_?parser|static|"
    r"session_?middleware|express-session|^session\(|cache|logging|logger|compress|allow_?any|optional|anonymous|"
    r"get_?(?:db|session|settings|config|conn|redis|client|repo)|db_?session|async_?session"
)
_ADMIN = re.compile(r"(?i)admin|staff|superuser|is_?internal|service_?account|require_?role|roles?_(?:required|accepted|allowed)|has_?role|hasRole|requireRole")
_PUBLIC_ROUTE = re.compile(
    r"(?i)(?:^|[/_.\s-])(?:health|healthz|healthcheck|health_check|ready|readyz|readiness|live|livez|liveness|ping|pong|status|"
    r"version|metrics|login|log-in|logout|log-out|signin|sign-in|sign_in|signup|sign-up|sign_up|register|registration|"
    r"auth|oauth2?|callback|token|tokens|refresh|forgot|forgot-password|reset-password|password-reset|recover|verify-email|"
    r"confirm|activate|public|static|assets|favicon|robots|sitemap|docs|redoc|openapi|swagger|webhook|webhooks|"
    r"well-known|\.well-known|contact|subscribe|newsletter|csrf|captcha|sso|saml|oidc|jwks)(?:$|[/_.\s-])"
)
_PUBLIC_NAME = re.compile(r"(?i)^(?:health|healthz|health_?check|ping|ready|readiness|liveness|login|log_?in|logout|signin|sign_?in|signup|sign_?up|register|authenticate|oauth|callback|get_?token|create_?token|issue_?token|refresh|forgot|reset_?password|verify_?email|webhook|handle_?webhook)")

_DENY = re.compile(
    r"(?i)\b40[134]\b|HTTP_40[134]|UNAUTHORIZED|FORBIDDEN|NOT_FOUND|Unauthorized|Forbidden|PermissionDenied|PermissionError|"
    r"NotAuthenticated|AuthenticationFailed|AuthenticationError|AuthorizationError|AuthError|AccessDenied|NotFound|"
    r"Http404|abort\s*\(|redirect\s*\(|notFound\s*\(|raise\b|throw\b|gr\.Error|st\.stop|return\s+(?:False|false|None|null)\b|"
    r"ctx\.throw|c\.text\(.*40|res\.sendStatus"
)
_AUTH_DENY = re.compile(
    r"(?i)\b40[13]\b|HTTP_40[13]|UNAUTHORIZED|FORBIDDEN|Unauthorized|Forbidden|PermissionDenied|NotAuthenticated|"
    r"AuthenticationFailed|AuthenticationError|AuthorizationError|AuthError|AccessDenied|"
    r"redirect\s*\([^)]*(?:login|sign-?in|auth)|not\s+(?:authenticated|authori[sz]ed|logged)|unauthenticated|login required"
)
_AUTH_SUBJECT = re.compile(
    r"(?i)auth|token|jwt|session|user|api[_-]?key|apikey|logged|login|signed|credential|bearer|principal|claims|admin|role|identity|account|member|is_?valid|verified|password"
)

# Expressions that carry the authenticated caller's identity.
_IDENTITY = re.compile(
    r"(?<![\w.])(?:request\.user|req\.user|req\.auth|req\.session|req\.account|req\.currentUser|request\.state\.\w*(?:user|auth|account|tenant|org|principal|claims|sub)\w*|"
    r"request\.auth|request\.session|request\.username|req\.username|request\.scope\[\s*['\"]user|self\.request\.user|g\.user|g\.current_user|"
    r"current_user|currentUser|logged_?in_?user|loggedInUser|auth_?user|authUser|authenticated_?user|authenticatedUser|"
    r"session_?user|sessionUser|session\??\.(?:user|userId|sub|account|tenant|org)|session(?:\.get\(|\[)\s*['\"]_?(?:user|uid|email|account|sub|tenant|org|auth)|flask\.session|flask\.g\b|flask_login|"
    r"(?:info\.)?(?:context|ctx)\.(?:user|current_user|currentUser|session|auth|userId|user_id|account|tenant)|"
    r"c\.(?:get|var)\(?\.?['\"]?(?:user|jwtPayload|session)|res\.locals\.(?:user|auth|session)|"
    r"st\.user|st\.experimental_user|st\.session_state(?:\.|\[\s*['\"]|\.get\(\s*['\"])(?:user|username|email|account|auth)|"
    r"cl\.user_session\.get\(\s*['\"]user|auth\(\)|getServerSession|getSession\(|currentUser\(|getAuth\(|auth\.api\.getSession|"
    r"supabase\.auth\.getUser|auth\.getUser|get_jwt_identity|get_jwt\(|event\.requestContext|requestContext|"
    r"user_session|caller_id|callerId|viewer\b|principal\b|jwt_payload|jwtPayload|token_data|tokenData|token_payload|claims\b)"
)
_OWNER_FIELD = (
    r"(?:owner|owner_?id|ownerId|owned_?by|user|user_?id|userId|uid|userid|author|author_?id|authorId|creator|creator_?id|creatorId|"
    r"created_?by|createdBy|created_?by_?id|createdById|uploaded_?by|uploadedBy|account|account_?id|accountId|tenant|tenant_?id|tenantId|"
    r"org|org_?id|orgId|organi[sz]ation|organi[sz]ation_?id|organizationId|team|team_?id|teamId|workspace|workspace_?id|workspaceId|"
    r"customer_?id|customerId|member_?id|memberId|members|company_?id|companyId|belongs_?to|profile_?id|profileId|sender_?id|recipient_?id|patient_?id)"
)
_OWNER_COL = re.compile(
    r"(?i)(?:^|[\s'\"(])['\"]?(owner|owner_?id|owned_by|user|user_?id|author|author_?id|creator_?id|created_?by(?:_?id)?|uploaded_by|"
    r"account_?id|tenant_?id|org_?id|organi[sz]ation_?id|workspace_?id|customer_?id|team_?id)['\"]?\s*(?::|=|\s+(?:String|Int|uuid|int|text|varchar))"
)
_POLICY_CALL = re.compile(
    r"(?i)\b[\w.]*(?:authori[sz]e|check_?(?:object_?)?(?:perm|access|owner|ownership|authz|can)|has_?(?:object_?)?(?:perm|access)|"
    r"can_?(?:access|read|view|edit|write|update|delete|manage|see|modify)|is_?(?:owner|allowed|member|authori[sz]ed|permitted|accessible)|"
    r"owns|assert_?(?:owner|access|can|perm|auth|member)|ensure_?(?:owner|access|can|perm|member|auth)|require_?(?:owner|access|perm|member|ownership)|"
    r"verify_?(?:owner|ownership|access|perm|member)|validate_?(?:owner|access|perm)|enforce|ability\.can|policy|policies|"
    r"get_?object_?or_?403|for_?user|owned_?by|visible_?to|accessible_?by|accessibleBy|scoped|belongs_?to|user_?can|allowed_?to|"
    r"check_?object_?permissions|isAllowed|isMember|userCan)\w*\s*\("
)

_REQUEST_INPUT = re.compile(
    r"\b(?:request|req)\.(?:args|form|values|json|get_json|data|GET|POST|body|query|query_params|path_params|params|files|view_args|match_info|nextUrl\.searchParams)\b|"
    r"\b(?:await\s+)?(?:request|req)\.(?:json|formData|text)\s*\(|\bsearchParams\.get\s*\(|\bc\.req\.(?:param|query|json|valid)\s*\(|"
    r"\bctx\.(?:params|query|request\.body)\b|\bevent(?:\.|\[\s*['\"])(?:pathParameters|queryStringParameters|body)|"
    r"\b(?:await\s+)?(?:context|ctx|props)\.params\b|\bformData\.get\s*\(|\bst\.query_params\b"
)
_ID_NAME = re.compile(
    r"(?:^|_)(?:id|ids|pk|uuid|guid|uid|key|slug|handle|number|no|ref|username|email|file|filename|file_name|filepath|path|object|name|account|user|doc|record)$|"
    r"[a-z0-9](?:Id|ID|Ids|IDs|Uuid|UUID|Key|Slug|Number|Name|name|Path|Email)$|^(?:id|pk|uuid|guid|uid|key|slug|username|email|filename|filepath|user|account)$"
)
_STRICT_ID = re.compile(r"(?:^|_)(?:id|ids|pk|uuid|guid|uid)$|[a-z0-9](?:Id|ID|Ids|IDs|Uuid|UUID)$|^(?:id|pk|uuid|guid|uid|_id)$")
_NOT_ID = re.compile(r"(?i)^(?:page|limit|offset|skip|take|size|per_?page|page_?size|sort|order|q|query|search|term|keyword|filter|format|lang|locale|cursor|count|start|end|date|type|status|category|request_?id|trace_?id|correlation_?id|idempotency_?key|api_?key|apikey|token|code|state|nonce|password|otp|sort_?key|cache_?buster|first_?name|last_?name|display_?name|full_?name|title)$")

_PUBLIC_RESOURCE = re.compile(
    r"(?i)^(?:products?|catalog(?:ue)?s?|categor(?:y|ies)|countr(?:y|ies)|currenc(?:y|ies)|languages?|locales?|tags?|brands?|"
    r"public\w*|faqs?|genres?|regions?|cities|city|timezones?|plans?|pricing|articles?|blogs?|news|movies?|books?|recipes?|"
    r"listings?|stores?|locations?|courses?|topics?|menus?|features?|releases?|docs?_?pages?|help\w*|announcements?|species|airports?)$"
)

# Data access calls.
_STRONG_ACCESS = re.compile(
    r"(?<![\w$])(?P<call>(?:[\w$]+\??\.)*(?:get_object_or_404|get_list_or_404|get_or_404|first_or_404|find_by_id|findById|findByIdAnd\w+|"
    r"findByPk|find_by_pk|get_by_id|getById|findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findOne|find_one|findOneAnd\w+|"
    r"find_one_and_\w+|findOneOrFail|findOneBy|findOneByOrFail|findMany|deleteOne|delete_one|deleteMany|delete_many|updateOne|update_one|"
    r"updateMany|update_many|replace_one|destroy|get_item|delete_item|update_item|get_object|delete_object|head_object|"
    r"generate_presigned_url|getSignedUrl|createSignedUrl|download_blob|download_file|filter_by|get_queryset|objects\.(?:get|filter|exclude)|"
    r"query\.get|get_or_none|fetchrow|fetch_one|fetchrow|hget|hgetall|hdel|GetObjectCommand|DeleteObjectCommand|GetCommand|DeleteCommand|UpdateCommand|"
    r"send_file|send_from_directory|FileResponse|sendFile|download|readFile|readFileSync|createReadStream|unlink|unlinkSync))\s*\("
)
_WEAK_ACCESS = re.compile(
    r"(?<![\w$])(?P<call>(?P<recv>[\w$]+(?:\??\.[\w$]+)*)\??\.(?P<verb>get|find|fetch|load|read|retrieve|lookup|select|delete|remove|update|"
    r"patch|where|eq|match|filter|one|first|single|del|scalars?|exec|execute|executemany|fetchone|fetchall|fetchval|query|raw|executeRaw|queryRaw|unsafe|all|run|prepare))\s*\("
)
_STORE_RECV = re.compile(
    r"(?i)(?:^|[._])(?:db|database|conn|connection|cursor|cur|session|sess|dbsession|db_session|repo|repository|dao|store|storage|table|tbl|"
    r"collection|coll|col|model|models|orm|crud|prisma|knex|supabase|mongo|redis|cache|kv|bucket|s3|blob|gcs|dynamo\w*|firestore|pool|"
    r"client|manager|objects|queryset|qs|engine|tx|trx|sql|pg|mysql|sqlite|r|records|data_?store|dal)\w*$|"
    r"(?:repo|repository|store|storage|dao|table|collection|crud|db|manager|cache|bucket|service|client)$"
)
_NOT_STORE_RECV = re.compile(
    r"(?i)^(?:request|req|res|response|resp|os|os\.environ|environ|env|process|config|settings|conf|cfg|params|kwargs|args|options|opts|"
    r"headers|cookies|form|formData|searchParams|query|payload|body|json|data|dict|d|map|result|results|row|item|meta|metadata|"
    r"self\.config|self\.settings|self\.options|logger|log|logging|console|axios|requests|httpx|http|https|aiohttp|api|url|URL|"
    r"st\.session_state|session_state|flask\.session|request\.session|req\.session|g|c|ctx|context|event|info|state|app|router|"
    r"Object|Array|JSON|Math|Promise|str|list|set|re|np|pd|df|frame|i18n|t|localStorage|sessionStorage|window|document|navigator|"
    r"openai|anthropic|llm|chain|agent|tokenizer|encoder|embedder|embeddings)$"
)
_SQL = re.compile(r"(?is)\b(?:select\b.+\bfrom|update\b.+\bset|delete\s+from)\b")
_SQL_WHERE = re.compile(r"(?is)\bwhere\b(.+)")
_WRITE = re.compile(r"(?i)delete|remove|destroy|update|patch|replace|unlink|hdel|\bdel\b")
_FILE_ACCESS = re.compile(r"(?i)send_file|send_from_directory|FileResponse|sendFile|\.download$|readFile|createReadStream|unlink")
_CREATE = re.compile(r"(?i)\.(?:create|insert\w*|add|add_all|save|put_item|put|upsert|set|setex|hset|append|index|add_texts|add_documents|aadd_texts|aadd_documents|from_texts|log|write)\s*\(")

_ANY_DATA = re.compile(
    r"(?i)\.objects\.(?:all|get|filter|create|update|delete|exclude|values|count)|\bget_object_or_404\b|"
    r"\b(?:db|database|conn|connection|cursor|cur|session|db_session|repo|repository|crud|dao|store|storage|collection|table|prisma|supabase|mongo|redis|s3|bucket|pool|knex)[\w.]*\.\w+\s*\(|"
    r"\b(?:select|insert\s+into|delete\s+from|update\s+\w+\s+set)\b.+\b(?:from|values|set|where)\b|"
    r"\b(?:find_?by_?id|findById\w*|findUnique|findMany|findOne|find_one|insert_one|insertOne|delete_one|deleteOne|update_one|updateOne|get_item|put_item|delete_item|get_object|put_object|delete_object|read_sql\w*|read_csv|read_parquet|read_excel|to_sql|similarity_search\w*|similaritySearch\w*)\s*\(|"
    r"\b\w+(?:Repository|Repo|_repo|repository|_store|Store|Service|_service|service|_crud|Crud|DAO|Dao|_dao|Client|_client)\.\w+\s*\(|"
    r"\b[A-Z]\w*\.(?:find|findAll|create|update|destroy|query|get|all|save|insert|delete)\w*\s*\(|"
    r"\b(?:subprocess\.\w+|os\.system|os\.remove|shutil\.rmtree|execSync|spawn)\s*\(|"
    r"\b(?:send_file|FileResponse|sendFile|createReadStream)\s*\(|\.sendFile\s*\(|"
    r"\b(?:load|get|fetch|list|read|delete|remove|update|create|save|export|query|search|retrieve)_?(?:all_)?(?:users?|accounts?|customers?|records?|data|dataset|orders?|invoices?|documents?|docs?|files?|reports?|patients?|messages?|history|secrets?|settings|config|payments?|transactions?|employees?|tickets?|projects?|logs?|metrics|rows|table|dashboard|stats|analytics)\w*\s*\("
)
_SENSITIVE_NAME = re.compile(r"(?i)admin|internal|manage|users?\b|accounts?|customers?|billing|invoices?|payments?|export|private|secret|settings|config|dashboard|patients?|employees?|audit|debug|backup|credentials?|keys?\b|orders?|profile|messages?")

# Retrieval.
_VECTOR_SEARCH = re.compile(
    r"(?<![\w$])(?P<call>(?:[\w$]+\??\.)*(?:a?similarity_search\w*|a?max_marginal_relevance_search\w*|similaritySearch\w*|maxMarginalRelevanceSearch|"
    r"a?get_relevant_documents|getRelevantDocuments|semantic_?search|semanticSearch|vector_?search|vectorSearch|hybrid_?search|hybridSearch|"
    r"knn_?search|knnSearch|nearest_?neighbors?|find_?similar\w*|findSimilar\w*|search_?similar\w*|searchSimilar\w*|get_?similar\w*|getSimilar\w*|"
    r"similar_?(?:questions|queries|items|docs|search)\w*|near_?vector|nearVector|near_?text|nearText|query_points|search_?history|searchHistory))\s*\("
)
_VECTOR_CTX = re.compile(r"(?i)chroma|pinecone|qdrant|weaviate|milvus|faiss|lancedb|pgvector|vector_?store|vectorstore|vector_?db|vectordb|embedding|langchain|llama_index|VectorStoreIndex|opensearch|elasticsearch|meilisearch|typesense|algolia")
_VECTOR_GENERIC = re.compile(
    r"(?<![\w$])(?P<call>(?P<recv>[\w$.]*(?:index|collection|coll|store|retriever|vector|vdb|chroma|qdrant|pinecone|milvus|es|elastic|opensearch|search|memory|memories|history|knowledge|kb|table|client|engine)[\w]*)\.(?P<verb>query|search|retrieve|a?invoke|similarity|knn|msearch|recall|lookup)\w*)\s*\(",
    re.I,
)
_VECTOR_ARGS = re.compile(r"(?i)query_texts|queryTexts|query_embeddings|queryEmbeddings|n_results|nResults|top_?k|topK|vector|embedding|knn|\bk\s*[=:]|query_vector|num_candidates|match|multi_match|limit")
_SQL_SEARCH = re.compile(r"(?is)<=>|<->|<#>|\bcosine|\bMATCH\s*\(|\bILIKE\b|\bLIKE\b|to_tsvector|@@|similarity\s*\(")
_USER_CONTENT = re.compile(
    r"(?i)(?:past|previous|prior|recent|histor|user|customer|other|saved|stored|all|shared|global|chat|search|query|question|prompt)[_ -]?"
    r"(?:quer(?:y|ies)|questions?|prompts?|search(?:es)?|chats?|conversations?|messages?|histor(?:y|ies)|inputs?|requests?|threads?|sessions?)|"
    r"histor(?:y|ies)|conversations?|chat_?(?:logs?|messages?|memor)|memor(?:y|ies)|transcripts?|tickets?|inbox|emails?|notes|feedback|"
    r"user_?(?:data|content|docs?|documents?|files?|uploads?|notes|posts?)|private|personal|patients?|customers?|support_?(?:cases|tickets)"
)
_SHARED_CORPUS = re.compile(r"(?i)knowledge|kb\b|docs?\b|documentation|faq|wiki|manual|handbook|polic(?:y|ies)|product|catalog|help|public|corpus|papers?|articles?")
_REDACT = re.compile(r"(?i)\b[\w.]*(?:redact|anonymi[sz]|sanitiz|sanitis|scrub|mask|deidentif|de_identif|de-identif|pseudonym|obfuscat|strip_?pii|remove_?pii|pii_?(?:filter|clean)|censor|desensiti)\w*\s*\(")
_STORE_WRITE = re.compile(
    r"(?<![\w$])(?P<recv>[\w$]+(?:\.[\w$]+)*)\.(?P<verb>add|aadd|add_texts|aadd_texts|add_documents|aadd_documents|add_embeddings|addDocuments|addTexts|"
    r"upsert|insert|insert_one|insertOne|insert_many|create|index|save|store|put|put_item|append|log|record|persist|remember|save_context|add_message|add_user_message)\s*\("
)

_SPOOF_HEADER = re.compile(
    r"(?i)(?:headers?(?:\.get)?\s*[\(\[]\s*|\.get\(\s*|header\(\s*|META\.get\(\s*|META\[\s*)['\"](?:HTTP_)?(x[-_](?:user|userid|user[-_]?id|user[-_]?name|username|user[-_]?email|email|account|account[-_]?id|tenant|tenant[-_]?id|org[-_]?id|role|user[-_]?role|admin|is[-_]?admin|auth[-_]?user|authenticated[-_]?user|forwarded[-_]?user|remote[-_]?user)|user[-_]?id|x-ms-client-principal(?:-id|-name)?)['\"]"
)
_SPOOF_PARAM = re.compile(r"(?i)^(?:is_?admin|isAdmin|admin|role|user_?role|userRole|is_?staff|is_?superuser|access_?level|accessLevel|permissions?)$")

# The result of verifying a credential identifies the caller.
_VERIFIED = re.compile(r"(?i)\b(?:jwt\.(?:verify|decode)|jwtVerify|[\w.]*(?:verify|validate|decode|check)_?\w*(?:token|jwt|session|ticket|credential|signature)\w*|authenticate\w*)\s*\(")
_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")


# ------------------------------------------------------------------ results


@dataclass
class Gap:
    rule: str
    file: str
    line: int
    title: str
    detail: str
    entry: Entry | None = None
    trail: list[Ref] = field(default_factory=list)
    confidence: float = 0.7
    verdict: str = "detector"
    owned: bool = False


@dataclass
class Checked:
    entry: Entry
    status: str = "open"  # protected, public, open, gap
    guards: list[Ref] = field(default_factory=list)
    identity: set[str] = field(default_factory=set)
    admin: bool = False
    touches_data: bool = False
    path: list[Func] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    review: bool = False
    scoped: bool = False  # every lookup seen was tied to the caller

    @property
    def key(self) -> str:
        return f"{self.entry.file}:{self.entry.line}:{self.entry.label}"


@dataclass
class Analysis:
    inventory: Inventory
    checked: list[Checked] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    reach: dict[tuple[str, int, str], str] = field(default_factory=dict)
    private_data: list[str] = field(default_factory=list)

    def entry_for(self, file: str, line: int) -> str:
        """Handler name when ``line`` sits on a path an outside caller reaches."""

        src = self.inventory.sources.get(file)
        if src is None:
            return ""
        for item in self.checked:
            if item.entry.file == file and item.entry.line == line:
                return _plain(item.entry.handler.name)
        best: Func | None = None
        for func in src.funcs:
            if func.start <= line <= func.end and func.key in self.reach:
                if best is None or func.end - func.start < best.end - best.start:
                    best = func
        if best is not None:
            return self.reach[(best.key)]
        for item in self.checked:
            h = item.entry.handler
            if h.file == file and h.start <= line <= h.end:
                return _plain(h.name)
        return ""


def _plain(name: str) -> str:
    return re.sub(r"[.\s]+", " ", name).strip() or "handler"


# ------------------------------------------------------------------ helpers


def _strip_strings(text: str) -> str:
    """Blank literal text but keep interpolated expressions."""

    def keep(m: re.Match) -> str:
        s = m.group(0)
        prefix = m.group(1) or ""
        if "f" in prefix.lower():
            return " " + " ".join(re.findall(r"\{([^{}]*)\}", s)) + " "
        if s.startswith("`"):
            return " " + " ".join(re.findall(r"\$\{([^{}]*)\}", s)) + " "
        return "''"

    return _STRING.sub(keep, text)


_STRING = re.compile(r"(?:\b([rRbBfFuU]{1,2}))?(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`)")


def _names(text: str) -> set[str]:
    return set(_IDENT.findall(_strip_strings(text)))


def _args_at(text: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return text[open_idx + 1 :]


def _split(text: str) -> list[str]:
    parts, depth, cur, quote = [], 0, [], ""
    for c in text:
        if quote:
            cur.append(c)
            if c == quote:
                quote = ""
            continue
        if c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


_ASSIGN = re.compile(r"^(?:(?:const|let|var|export)\s+)?(?P<lhs>\{[^}]*\}|\[[^\]]*\]|\(?[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*\)?)\s*(?::[^=]+?)?\s*(?::=|=(?!=))\s*(?P<rhs>.+)$")
_FOR = re.compile(r"^(?:async\s+)?for\s*\(?\s*(?:const|let|var)?\s*(?P<lhs>[\w$,\s{}\[\]()]+?)\s+(?:in|of)\s+(?P<rhs>.+?)\)?\s*[:{]?$")


def _assigned(text: str) -> tuple[list[str], str]:
    m = _FOR.match(text) or _ASSIGN.match(text)
    if not m:
        return [], text
    lhs = m.group("lhs")
    if lhs.startswith("{"):
        names = []
        for part in lhs.strip("{}").split(","):
            ids = re.findall(r"[A-Za-z_$][\w$]*", part.split("=")[0])
            if ids:
                names.append(ids[-1])
        return names, m.group("rhs")
    return re.findall(r"[A-Za-z_$][\w$]*", lhs), m.group("rhs")


def _has_identity(text: str, ident: set[str]) -> bool:
    bare = _strip_strings(text)
    if _IDENTITY.search(bare) or _QUOTED_IDENTITY.search(text):
        return True
    return bool(ident) and bool(set(_IDENT.findall(bare)) & ident)


_QUOTED_IDENTITY = re.compile(
    r"(?<![\w.])(?:session(?:\.get\(|\[)\s*['\"]_?(?:user|uid|email|account|sub|tenant|org|auth)|request\.scope\[\s*['\"]user|"
    r"c\.get\(\s*['\"](?:user|jwtPayload|session)|st\.session_state(?:\[|\.get\()\s*['\"](?:user|email|account|auth)|cl\.user_session\.get\(\s*['\"]user)"
)


def _is_cond(text: str) -> bool:
    return bool(re.match(r"^(?:\}\s*)?(?:else\s*)?(?:if|elif|unless|assert|while)\b", text)) or bool(re.search(r"\?\s*.+:", text) and "throw" in text)


def _following(func: Func, idx: int, n: int = 3) -> str:
    return " ".join(s.text for s in func.stmts[idx : idx + n])


def _guard_named(expr: str) -> bool:
    head = expr.split("(")[0] if not expr.startswith("@") else expr
    if _NOT_GUARD.search(head):
        return False
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", head)
    return bool(_GUARD_NAME.search(spaced)) or bool(re.search(r"(?i)auth(?!or)|loginrequired|isauthenticated|jwt", head))


# ------------------------------------------------------------------ engine


class _Engine:
    def __init__(self, inv: Inventory) -> None:
        self.inv = inv
        self.owned_models: set[str] = set()
        self.plain_models: set[str] = set()
        self.user_stores: dict[str, Ref] = {}
        self.redacted_stores: set[str] = set()
        self._scan_models()

    # -- schema hints
    def _scan_models(self) -> None:
        for src in self.inv.sources.values():
            for cname, cls in src.classes.items():
                cols = []
                for item in cls.body:
                    target = item.target if isinstance(item, ast.AnnAssign) else (item.targets[0] if isinstance(item, ast.Assign) and item.targets else None)
                    if isinstance(target, ast.Name):
                        cols.append(target.id)
                if not cols:
                    continue
                bases = " ".join(ast.unparse(b) for b in cls.bases)
                if not re.search(r"Model|Base|DeclarativeBase|Document|SQLModel|Entity|Table|db\.", bases + " ".join(ast.unparse(k.value) for k in cls.keywords)) and not cls.keywords:
                    continue
                if re.search(r"BaseModel|Schema|TypedDict", bases):
                    continue
                if any(_OWNER_COL.search(f"{c}:") for c in cols):
                    self.owned_models.add(cname.lower())
                else:
                    self.plain_models.add(cname.lower())
            if src.lang == "js":
                for m in re.finditer(r"(?:const|let|var)\s+(\w+?)(?:Schema|schema|Model)?\s*=\s*new\s+(?:mongoose\.)?Schema\s*(?:<[^>]*>)?\(\s*\{(.{0,3000}?)\n\}\)?", src.code, re.S):
                    name = m.group(1).lower()
                    (self.owned_models if re.search(r"(?m)^\s*(?:owner|ownerId|user|userId|author|createdBy|account|accountId|tenantId|orgId|organizationId|teamId|workspaceId)\s*:", m.group(2)) else self.plain_models).add(name)

    def model_kind(self, name: str) -> str:
        low = name.lower()
        cands = {low, low.rstrip("s"), low + "s", re.sub(r"ies$", "y", low)}
        if cands & self.owned_models:
            return "owned"
        if cands & self.plain_models:
            return "plain"
        return ""

    # -- authentication
    def gate_in(self, func: Func, depth: int = 0) -> Ref | None:
        """An inline check in ``func`` that turns away unauthenticated callers."""

        for i, s in enumerate(func.stmts):
            t = s.text
            if _is_cond(t) and _AUTH_SUBJECT.search(t):
                window = _following(func, i, 4)
                if _AUTH_DENY.search(window) or (
                    re.search(r"(?i)is_?logged_?in|logged_?in|authenticated|authentication_status|is_?auth|session_state|st\.user|session", t)
                    and re.search(r"st\.stop|st\.login|return\b|raise|throw|redirect|gr\.Error|sys\.exit", window)
                    and re.search(r"(?i)\bnot\b|!|is None|== ?None|null|undefined|False|false", t)
                ):
                    return Ref(func.file, s.line, "inline auth check")
            if re.search(r"(?i)\b(?:jwt\.decode|jwt\.verify|jwtVerify|verify_?jwt|verifyIdToken|verify_?id_?token|authenticate_?request|require_?auth|check_?auth|verify_?auth|ensure_?auth|require_?user|requireUser|requireAuth|requireSession|get_?required|auth\.protect|withApiAuthRequired|validate_?api_?key|verify_?api_?key|check_?api_?key|verify_?signature|construct_?event|constructEvent)\w*\s*\(", t):
                return Ref(func.file, s.line, "inline auth check")
            if re.search(r"\bst\.login\s*\(|authenticator\.login\s*\(|check_password\(\)", t) and "streamlit" in self.inv.sources[func.file].text:
                return Ref(func.file, s.line, "Streamlit login")
        if depth < 1:
            for call in sorted(func.calls):
                short = call.rsplit(".", 1)[-1]
                if not _guard_named(short) or _PUBLIC_NAME.match(short) and not short.lower().startswith("auth"):
                    continue
                callee = self.inv.resolve(call, func.file, func.owner)
                if callee is None:
                    if re.search(r"(?i)^(?:require|ensure|assert|enforce|verify|check|validate)_?\w*(?:auth|user|login|session|token|admin|role|perm)", short):
                        line = next((s.line for s in func.stmts if call in s.text), func.start)
                        return Ref(func.file, line, f"{short}()")
                    continue
                if callee is func:
                    continue
                hit = self.gate_in(callee, depth + 1)
                if hit is not None:
                    return hit
                if _DENY.search(callee.body) and _AUTH_SUBJECT.search(callee.body):
                    return Ref(callee.file, callee.start, f"{callee.name}()")
        return None

    def judge_guard(self, expr: str, ref: Ref, entry: Entry) -> tuple[bool, str]:
        """Whether a declared guard authenticates, and the identity param it yields."""

        param = ""
        if expr.startswith("@dep:"):
            _, param, expr = expr.split(":", 2)
        if expr == "@next-mw":
            return True, ""
        if expr.startswith("@perm:"):
            body = expr[6:]
            return (bool(body.strip("[]() ")) and not re.fullmatch(r"[\[(]\s*(?:\w+\.)?AllowAny\s*,?\s*[\])]", body)), ""
        if expr.startswith("@mw:"):
            name = expr[4:]
            if "@" in name:
                short, owner = name.split("@")
                mw = next((f for f in self.inv.sources[ref.file].funcs if f.name == short and f.owner == owner), None)
            else:
                mw = self.inv.resolve(name, ref.file)
            if mw is None:
                return False, ""
            if any(_guard_named(d) and "middleware" not in d for d in mw.decorators):
                return True, ""
            exempt = self._exempt(mw, entry)
            return (self.gate_in(mw) is not None and not exempt), ""
        if "{" in expr and re.search(r"(?i)(?:preHandler|onRequest|preValidation|beforeHandle|middleware)\s*:\s*\[?\s*([\w.]+)", expr):
            expr = re.search(r"(?:preHandler|onRequest|preValidation|beforeHandle|middleware)\s*:\s*\[?\s*([\w.]+)", expr).group(1)
        elif re.search(r"=>|function", expr):
            return bool(_AUTH_DENY.search(expr) and _AUTH_SUBJECT.search(expr)), ""
        head = re.match(r"[\w$.]+", expr.strip())
        if not head:
            return False, ""
        name = head.group(0)
        short = name.rsplit(".", 1)[-1]
        if re.search(r"\.(?:get|post|put|patch|delete|route|api_route|websocket|callback|tool|on|field|mutation)$", name) or short in {"api_view", "require_http_methods", "require_GET", "require_POST", "action", "wraps"}:
            return False, ""
        if short in {"permission_classes", "authentication_classes"}:
            return not re.search(r"AllowAny|[\[(]\s*[\])]", expr), ""
        if _NOT_GUARD.search(name):
            return False, ""
        target = self.inv.resolve(name, ref.file)
        named = _guard_named(name)
        if target is not None:
            if self.gate_in(target) is not None or (named and _AUTH_SUBJECT.search(target.body)):
                return True, param
            # A dependency chain: def current(user = Depends(verify)).
            for meta in target.param_meta.values():
                for dep in re.findall(r"(?:Depends|Security)\s*\(\s*([\w.]+)", meta):
                    if _guard_named(dep):
                        return True, param
            if param and re.search(r"(?i)user|account|principal|caller|member|identity|tenant", param) and re.search(r"(?i)token|auth|session|cookie|header", target.body + " ".join(target.param_meta.values())):
                return True, param
            return False, ""
        if named:
            return True, param
        if param and re.fullmatch(r"(?i)(?:current_?)?(?:user|account|principal|caller|member|identity|auth|claims|token_data|tenant)", param):
            return True, param
        return False, ""

    def _exempt(self, mw: Func, entry: Entry) -> bool:
        if not entry.route:
            return False
        src = self.inv.sources[mw.file]
        text = mw.body
        for name in _names(mw.body):
            if name in src.consts and re.search(r"(?i)public|exempt|open|skip|allow|exclude|whitelist|unauth|no_auth", name):
                text += " " + src.consts[name]
        for lit in re.findall(r"['\"](/[^'\"]*)['\"]", text):
            if lit != "/" and (entry.route == lit or entry.route.startswith(lit.rstrip("*"))):
                if re.search(r"(?i)public|exempt|skip|exclude|allow|whitelist|open|no_auth|return\s+(?:await\s+)?(?:call_next|None)|next\(\)", text):
                    return True
        return False

    def authenticate(self, item: Checked) -> None:
        entry = item.entry
        item.guards = list(entry.guards)
        explicit_open = any(
            (e.startswith("@perm:") and not self.judge_guard(e, r, entry)[0]) or re.match(r"permission_classes\(.*AllowAny", e)
            or re.search(r"(?i)login_not_required|auth_exempt|skip_auth|public_route|allow_anonymous", e)
            for e, r in entry.guard_exprs
        )
        for expr, ref in entry.guard_exprs:
            if explicit_open and ref.note.startswith(("DRF default", "LoginRequiredMiddleware", "middleware", "before_request")):
                continue
            ok, param = self.judge_guard(expr, ref, entry)
            if ok:
                item.guards.append(ref)
                if param:
                    item.identity.add(param)
                if _ADMIN.search(expr):
                    item.admin = True
        inline = self.gate_in(entry.handler)
        if inline is not None:
            item.guards.append(inline)
        if re.search(r"(?i)(?:is_?staff|is_?superuser|is_?admin|isAdmin|role\s*[!=]==?\s*['\"]admin|['\"]admin['\"]\s*(?:not\s+)?in)", entry.handler.body) and _DENY.search(entry.handler.body):
            item.admin = True

    # -- walking a request path
    def walk(self, item: Checked, mode: str) -> None:
        entry = item.entry
        taint: dict[str, str] = {}
        for p in entry.inputs:
            taint[p] = p
        self.visits = 0
        self.seen: set = set()
        self._walk(item, entry.handler, taint, set(item.identity), [], 0, False, mode)

    def _walk(self, item, func, taint, ident, trail, depth, covered, mode) -> None:
        key = (func.key, tuple(sorted(taint)))
        if key in self.seen or self.visits >= _MAX_VISITS:
            return
        self.seen.add(key)
        self.visits += 1
        if mode == "scan" and all(f.key != func.key for f in item.path):
            item.path.append(func)
        taint = dict(taint)
        ident = set(ident)
        src = self.inv.sources[func.file]
        derived: dict[str, str] = {}  # loaded object -> origin
        local_sql: dict[str, str] = {}
        # A policy or comparison anywhere in this function that ties caller to object.
        func_checked = covered or self._function_checks(func, taint, ident)
        if not func_checked and func.node is None and func.owner and func.file.endswith(".py"):
            # A generic Django view whose get_queryset already filters by the caller.
            func_checked = any(_has_identity(s.text, ident) and "filter" in s.text for s in func.stmts[:-1])

        for i, s in enumerate(func.stmts):
            t = s.text
            if re.match(r"^(?:logger|logging|log|console|print|_log|LOG|self\.log\w*)\b", t):
                continue
            lhs, rhs = _assigned(t)
            from_req = bool(_REQUEST_INPUT.search(rhs))
            used = _names(rhs)
            origin = next((taint[n] for n in sorted(used & taint.keys())), "")
            if from_req and not origin:
                origin = _input_name(rhs) or (lhs[0] if lhs else "request")
            if _SQL.search(rhs) or re.search(r"(?i)\bselect\s*\(|\.where\s*\(|\.filter", rhs):
                for n in lhs:
                    local_sql[n] = rhs
            full = t
            for n in used:
                if n in local_sql and n not in lhs:
                    full = f"{full} {local_sql[n]}"
                elif n in src.consts and _SQL.search(src.consts[n]):
                    full = f"{full} {src.consts[n]}"

            if mode == "scan":
                if _ANY_DATA.search(full) and not re.match(r"^(?:return\s+)?(?:jsonify|JSONResponse)\(\s*\{?['\"]?(?:status|ok)", t):
                    item.touches_data = True
                if origin:
                    self._note_write(func, s, rhs, ident, func_checked)
                    self._spoofed(item, func, i, t, lhs, rhs, trail)
                if _SPOOF_HEADER.search(t):
                    self._spoof_header(item, func, i, t, trail)
            else:
                hit = self._retrieval(item, func, i, full, origin, ident, func_checked, trail, lhs)
                if not hit and origin:
                    hit = self._idor(item, func, i, full, origin, taint, ident, func_checked, trail, lhs)
                    if hit:
                        item.scoped = True
                        for n in lhs:
                            derived[n] = origin

            # Follow helpers.
            if depth < _MAX_DEPTH:
                for call, args in _calls_in(rhs):
                    callee = self.inv.resolve(call, func.file, func.owner)
                    if callee is None or callee is func or callee.name in {"__init__"}:
                        continue
                    if mode == "check" and _VERIFIED.search(call + "("):
                        continue
                    ctaint, cident = self._bind(callee, args, taint, ident)
                    if mode == "check" and not ctaint and not self._may_search(callee):
                        continue
                    if mode == "scan" and not ctaint and depth >= 2:
                        continue
                    step = [*trail, Ref(func.file, s.line, f"{func.name} calls {callee.name}")]
                    self._walk(item, callee, ctaint, cident, step, depth + 1, func_checked, mode)

            if lhs:
                if _VERIFIED.search(rhs):
                    ident.update(lhs)
                    for n in lhs:
                        taint.pop(n, None)
                elif _has_identity(rhs, ident) and not from_req and not (used & taint.keys() and self._access_calls(rhs)):
                    ident.update(lhs)
                    for n in lhs:
                        taint.pop(n, None)
                elif origin:
                    if self._access_calls(rhs) or _VECTOR_SEARCH.search(rhs):
                        for n in lhs:
                            taint.pop(n, None)
                            derived[n] = origin
                    else:
                        for n in lhs:
                            taint[n] = n if (from_req or origin in {"request", "body", "data", "payload", "params", "args", "event", "form", "formData", "input", "req_body"}) else origin
                            if from_req and len(lhs) == 1 and _input_name(rhs):
                                taint[n] = _input_name(rhs)

    def _may_search(self, func: Func) -> bool:
        return bool(_VECTOR_SEARCH.search(func.body) or (_VECTOR_CTX.search(self.inv.sources[func.file].text) and _VECTOR_GENERIC.search(func.body)))

    def _bind(self, callee: Func, args: str, taint, ident):
        ctaint: dict[str, str] = {}
        cident: set[str] = set()
        for pos, arg in enumerate(_split(args)):
            kw = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$", arg)
            if kw:
                pname, val = kw.group(1), kw.group(2)
            elif pos < len(callee.params):
                pname, val = callee.params[pos], arg
            else:
                continue
            used = _names(val)
            if _REQUEST_INPUT.search(val):
                ctaint[pname] = _input_name(val) or pname
            elif used & taint.keys():
                o = taint[sorted(used & taint.keys())[0]]
                attr = re.search(r"\.(\w+)$|\[['\"](\w+)['\"]\]$", val.strip())
                ctaint[pname] = (attr.group(1) or attr.group(2)) if attr else (pname if _STRICT_ID.search(pname) else o)
            elif _has_identity(val, ident):
                cident.add(pname)
            elif val.strip() in {"request", "req", "ctx", "context", "info"} and pname not in {"request", "req", "ctx", "context", "info"}:
                if re.search(rf"\b{re.escape(pname)}\.(?:user|auth|session|state)\b", callee.body):
                    cident.add(pname)
        return ctaint, cident

    # -- ownership
    def _function_checks(self, func: Func, taint: dict[str, str], ident: set[str]) -> bool:
        ident = set(ident)
        for s in func.stmts:
            lhs, rhs = _assigned(s.text)
            if lhs and _has_identity(rhs, ident) and not _REQUEST_INPUT.search(rhs) and not (_names(rhs) & taint.keys()):
                ident.update(lhs)
        for i, s in enumerate(func.stmts):
            t = s.text
            has_id = _has_identity(t, ident)
            if _POLICY_CALL.search(t) and not re.search(r"(?i)csrf|content.?security|cors", t):
                if has_id or not ident or re.search(r"(?i)owner|object|access|can|perm", t):
                    if not re.search(r"(?i)^\s*(?:def|function)\b", t):
                        return True
            if not has_id:
                continue
            if _is_cond(t):
                cond = t
                # The comparison must involve something besides the caller.
                others = [n for n in _names(cond) - ident if not _COND_NOISE.match(n)]
                compares = re.search(r"[!=]==?|\bnot in\b|\bin\b|\bis not\b|\.includes\(|\.has\(|\.equals\(|\.some\(|\.contains\(", cond)
                if compares and others and not re.fullmatch(r".*(?:==|!=|===|!==|is not|is)\s*(?:None|null|undefined|''|\"\"|True|False|true|false)\s*\)?\s*[:{]?", cond.strip()):
                    if t.startswith("assert") or _DENY.search(_following(func, i, 4)):
                        return True
                # if not membership(user, doc_id)
                if others and re.search(r"\w\s*\(", cond) and (_names(cond) & taint.keys()) and _DENY.search(_following(func, i, 4)):
                    return True
            # Passing both the id and the caller to a helper that scopes the lookup.
            if _names(t) & taint.keys() or _REQUEST_INPUT.search(t):
                for call, args in _calls_in(t):
                    if _has_identity(args, ident) and (_names(args) & taint.keys() or _REQUEST_INPUT.search(args)):
                        callee = self.inv.resolve(call, func.file, func.owner)
                        if callee is None and not re.search(r"(?i)log|print|track|audit|emit|record|metric|cache_key|render|jsonify|json$|dict$|Response", call):
                            if not _CREATE.search(call + "("):
                                return True
        return False

    def _access_calls(self, text: str) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for m in _STRONG_ACCESS.finditer(text):
            call = m.group("call")
            verb = call.rsplit(".", 1)[-1]
            if verb in {"download", "destroy", "unlink", "readFile", "readFileSync"} and "." not in call and verb in {"download", "destroy"}:
                continue
            if verb == "get_queryset":
                continue
            found.append((call, _args_at(text, m.end() - 1)))
        for m in _WEAK_ACCESS.finditer(text):
            call, recv, verb = m.group("call"), m.group("recv"), m.group("verb")
            args = _args_at(text, m.end() - 1)
            if _NOT_STORE_RECV.match(recv) or recv.startswith(("request.", "req.", "os.", "self.request")):
                continue
            if verb in {"execute", "executemany", "exec", "fetchone", "fetchall", "fetchval", "query", "raw", "executeRaw", "queryRaw", "unsafe", "run", "all", "scalar", "scalars", "prepare"}:
                if _SQL.search(text) or re.search(r"\bselect\s*\(|\.where\s*\(|\b(?:update|delete)\s*\(\s*[A-Z]", text):
                    found.append((call, args))
                continue
            if verb in {"where", "eq", "match", "filter"}:
                if re.search(r"\bselect\s*\(|\.query\s*\(|\.from\s*\(|\.table\s*\(|objects|\.where\s*\(|\b(?:update|delete)\s*\(\s*[A-Z]", text) or _STORE_RECV.search(recv):
                    if verb == "filter" and "=>" in args:
                        continue
                    found.append((call, args))
                continue
            tail = recv.rsplit(".", 1)[-1]
            if recv in {"session", "self.session", "sess"} and verb == "get" and not re.match(r"\s*[A-Z]\w*\s*,", args):
                continue  # a web session, not an ORM session
            orm = re.search(r"(?i)(?:^|\.)(?:prisma|db|drizzle|tx|trx)\.\w+$", recv) and re.search(r"where\s*:", args)
            if orm or _STORE_RECV.search(tail) or (tail[:1].isupper() and verb in {"find", "get", "delete", "update", "remove"} and self.model_kind(tail)):
                if re.search(r"(?i)client$", tail) and not re.search(r"(?i)redis|db|mongo|s3|storage|dynamo|supabase|kv|cache|firestore", tail):
                    continue
                if re.search(r"(?i)service$", tail):
                    continue
                found.append((call, args))
        # Chained Supabase / knex / SQLAlchemy builders.
        if not found:
            m = re.search(r"\.(eq|match|where|filter|in)\s*\(", text)
            if m and re.search(r"\.from\s*\(|\.table\s*\(|\bselect\s*\(|\.query\s*\(|\b(?:update|delete)\s*\(\s*[A-Z]", text):
                found.append((m.group(1), text[m.start():]))
            m = re.search(r"\bknex\(\s*['\"](\w+)['\"]\s*\)\.where\s*\(", text)
            if m:
                found.append((f"{m.group(1)}.where", _args_at(text, m.end() - 1)))
        return found

    def _idor(self, item, func, i, text, origin, taint, ident, checked, trail, lhs) -> bool:
        stmt = func.stmts[i]
        calls = self._access_calls(text)
        if not calls:
            return False
        call, args = calls[0]
        verb = call.rsplit(".", 1)[-1]
        # Resolve helpers ourselves when the body is in the repository.
        callee = self.inv.resolve(call, func.file, func.owner)
        if callee is not None and callee is not func and verb not in {"get_object_or_404"} and not _SQL.search(text):
            return False
        sql = _SQL.search(text)
        scope_text = text if (sql or re.search(r"\.where|\.filter|\.eq\(|select\s*\(", text)) else args
        keyed = [n for n in _names(scope_text) & taint.keys()]
        if not keyed and not _REQUEST_INPUT.search(scope_text):
            return False
        name = self._key_name(scope_text, keyed, taint) or origin
        is_file = bool(_FILE_ACCESS.search(call))
        if _NOT_ID.match(name):
            return False
        if not (_ID_NAME.search(name) or any(_ID_NAME.search(k) for k in keyed)):
            if not re.search(r"(?i)\b(?:_?id|pk|uuid|key|slug)\b\s*[=:]|ById|by_id|ByPk|get_object_or_404|\.get$|get_item|get_object", f"{call} {args}"):
                return False
            if re.search(r"(?i)search|query|term|text|message|prompt|content|question", name):
                return False
        if re.search(r"(?i)^(?:name|file|path|object|key|ref|user)$", name) and not (is_file or _STRICT_ID.search(" ".join(keyed)) or re.search(r"get_object|GetObject|get_item|objects\.get|get_object_or_404", call)):
            if name.lower() != "user":
                return False
        if sql and not _SQL_WHERE.search(text):
            return False
        if re.search(r"(?i)\binsert\s+into\b", text):
            return False
        if verb in {"findMany", "filter", "filter_by", "objects.filter"} or call.endswith("objects.filter"):
            if not (_STRICT_ID.search(name) or any(_STRICT_ID.search(k) for k in keyed)):
                return False
        if checked or item.admin:
            return True
        if _has_identity(scope_text, ident) or _has_identity(text, ident):
            return True
        # A later statement in the same function may narrow the result to the caller.
        if self._narrowed_later(func, i, lhs, ident):
            return True
        resource = _resource(call, args, text, name)
        writes = bool(_WRITE.search(verb) or re.search(r"(?i)\b(?:update\s+\w+\s+set|delete\s+from)\b|\.(?:delete|update|remove)\s*\(", text)
                      or re.search(r"DELETE|PUT|PATCH|DESTROY|UPDATE", item.entry.method))
        if not writes and lhs:
            rest = " ".join(s.text for s in func.stmts[i + 1 :])
            writes = any(re.search(rf"\b{re.escape(n)}\.(?:delete|save|update|destroy|remove)\s*\(|\.delete\(\s*{re.escape(n)}\s*\)", rest) for n in lhs)
        kind = self.model_kind(resource)
        if kind != "owned" and not writes:
            if _PUBLIC_RESOURCE.match(resource) or any(_PUBLIC_RESOURCE.match(seg) for seg in item.entry.route.split("/") if seg):
                return True
            if kind == "plain" and not re.search(r"(?i)user|account|member|customer|patient|employee|profile", resource):
                item.notes.append(f"{resource} has no owner column; lookup by {name} at {func.file}:{stmt.line} was not flagged")
                item.review = True
                return True
        if is_file and not item.guards and not re.search(r"(?i)user|account|private|invoice|report|document|export|upload|attachment|receipt|statement", f"{text} {item.entry.route}"):
            return True
        if re.search(r"(?i)cache", call) and not item.guards:
            return True
        if any(g.rule == IDOR for g in item.gaps):
            return True  # one finding per request path
        action = "changes" if writes else "loads"
        what = resource or "a record"
        item.gaps.append(Gap(
            IDOR, func.file, stmt.line,
            f"{what[:1].upper() + what[1:]} {'changed' if writes else 'loaded'} by caller-supplied {name} without owner check"[:80]
            if len(f"{what} changed by caller-supplied {name} without owner check") <= 80 else "Record accessed by caller-supplied id without owner check",
            f"`{name}` comes from the caller and {action} {what} here. No comparison with the caller's identity, "
            f"owner-scoped query, or permission check was found on this path."
            + (" The caller is signed in, but being signed in does not limit which records they reach." if item.guards else ""),
            item.entry, [*trail, Ref(func.file, stmt.line, "data access")],
            0.75 if kind == "owned" or writes else 0.65, owned=kind == "owned",
        ))
        return True

    def _key_name(self, text, keyed, taint) -> str:
        for k in sorted(keyed):
            m = re.search(rf"\b{re.escape(k)}(?:\??\.(\w+)|\[\s*['\"](\w+)['\"]\]|\.get\(\s*['\"](\w+)['\"])", text)
            if m:
                attr = next(g for g in m.groups() if g)
                if attr not in {"strip", "lower", "get", "toString", "value", "name"} or attr == "name" and not _STRICT_ID.search(k):
                    return attr
        for k in sorted(keyed):
            if _STRICT_ID.search(taint[k]) or _STRICT_ID.search(k):
                return taint[k] if _STRICT_ID.search(taint[k]) else k
        if keyed:
            return taint[sorted(keyed)[0]]
        return _input_name(text)

    def _narrowed_later(self, func, i, lhs, ident) -> bool:
        for s in func.stmts[i + 1 : i + 8]:
            if _has_identity(s.text, ident) and (_names(s.text) & set(lhs)):
                if re.search(r"(?i)filter|where|\bif\b|[!=]=|\bin\b|includes", s.text):
                    return True
        return False

    # -- retrieval
    def _note_write(self, func, s, rhs, ident, checked) -> None:
        for m in _STORE_WRITE.finditer(rhs):
            recv, verb = m.group("recv"), m.group("verb")
            tail = recv.rsplit(".", 1)[-1]
            if _NOT_STORE_RECV.match(recv) or re.search(r"(?i)log(?:ger)?$|headers|response|errors|warnings|form|queue|tasks|set$|seen|visited|stack|out|lines|parts|chunks|rows_out|messages_out", tail):
                continue
            vectorish = verb in {"add_texts", "aadd_texts", "add_documents", "aadd_documents", "add_embeddings", "addDocuments", "addTexts", "upsert", "save_context", "add_message", "add_user_message"}
            if not vectorish and not re.search(r"(?i)index|collection|store|vector|vdb|memory|memories|history|search|es$|elastic|chroma|qdrant|pinecone|db|table|repo", tail):
                continue
            if verb == "append" and not re.search(r"(?i)history|store|memory|past|previous", tail):
                continue
            self.user_stores.setdefault(tail.lower(), Ref(func.file, s.line, f"caller input stored in {tail}"))
            if _REDACT.search(func.body):
                self.redacted_stores.add(tail.lower())
        m = re.search(r"(?i)insert\s+into\s+['\"`]?(\w+)", rhs)
        if m:
            self.user_stores.setdefault(m.group(1).lower(), Ref(func.file, s.line, f"caller input stored in {m.group(1)}"))
            if _REDACT.search(func.body):
                self.redacted_stores.add(m.group(1).lower())

    def _retrieval(self, item, func, i, text, origin, ident, checked, trail, lhs) -> bool:
        stmt = func.stmts[i]
        src = self.inv.sources[func.file]
        call = ""
        m = _VECTOR_SEARCH.search(text)
        if m:
            call = m.group("call")
            callee = self.inv.resolve(call, func.file, func.owner)
            if callee is not None and callee is not func:
                return False
        else:
            g = _VECTOR_GENERIC.search(text)
            if g and (_VECTOR_CTX.search(src.text) or re.search(r"(?i)retriever|vector|vdb|memory|memories|history", g.group("recv"))):
                args = _args_at(text, g.end() - 1)
                recv = g.group("recv")
                if (_VECTOR_ARGS.search(args) or re.search(r"(?i)retriever|memory|memories|history|vector", recv)) and not re.search(r"(?i)^(?:requests|httpx|openai|llm|chain|agent)$|\.chat|completions|messages", recv):
                    if not (g.group("verb").lower().endswith("invoke") and "retriever" not in recv.lower()):
                        call = g.group("call")
            if not call and origin and _SQL.search(text) and _SQL_SEARCH.search(text):
                call = "sql"
            if not call and origin:
                r = re.search(r"\.rpc\(\s*['\"](\w*(?:match|search|similar)\w*)['\"]", text)
                if r:
                    call = r.group(1)
        if not call:
            return False
        item.touches_data = True
        item.review = True
        recv = call.rsplit(".", 1)[0].rsplit(".", 1)[-1].lower() if "." in call else ""
        table = ""
        tm = re.search(r"(?i)\bfrom\s+['\"`]?(\w+)", text) if call == "sql" else re.search(r"(?i)(?:index|collection(?:_name)?|namespace|table)\s*[=:]\s*['\"]([\w-]+)['\"]", text)
        if tm:
            table = tm.group(1).lower()
        store_def = src.consts.get(call.rsplit(".", 1)[0], "") if "." in call else ""
        context = " ".join([call, table, store_def, func.name, " ".join(lhs), item.entry.label, item.entry.handler.name])
        written = self.user_stores.get(table) or self.user_stores.get(recv)
        if written is None and call != "sql" and len(self.user_stores) >= 1 and _VECTOR_SEARCH.search(text):
            vec_writes = [r for k, r in self.user_stores.items() if re.search(r"vector|index|collection|store|vdb|memory|history", k)]
            if len(vec_writes) == 1 and (not recv or recv in {"self", "retriever"} or not _SHARED_CORPUS.search(context)):
                written = vec_writes[0]
        personal = bool(_USER_CONTENT.search(context)) or bool(_USER_CONTENT.search(_strip_noise(text)))
        if call == "sql" and not (personal or (written and re.search(r"(?i)<=>|<->|<#>|cosine|quer|question|prompt|search|chat|message|conversation", table))):
            return False
        if not (personal or written):
            item.notes.append(f"Search at {func.file}:{stmt.line}: could not tell whether the searched content is private to users")
            return True
        if item.admin or checked or _has_identity(text, ident):
            return True
        # A filter built earlier in the function, or results filtered afterwards.
        for s in func.stmts:
            if s is not stmt and _has_identity(s.text, ident) and re.search(r"(?i)filter|where|namespace|tenant|==|===|\bin\b|FieldCondition|MatchValue|must", s.text):
                if not re.search(r"(?i)is None|== ?null|not \w+:$", s.text) or (_names(s.text) & set(lhs)):
                    return True
        if _REDACT.search(func.body) or _REDACT.search(item.entry.handler.body) or (table or recv) in self.redacted_stores:
            item.notes.append(f"Search at {func.file}:{stmt.line} spans all users but its results pass through redaction; confirm that is intended")
            return True
        why = f"Caller-submitted content is written to this store at {written.file}:{written.line}." if written else "The searched content appears to come from users."
        steps = [*trail, Ref(func.file, stmt.line, "search over stored content")]
        if written:
            steps.append(written)
        item.gaps.append(Gap(
            RETRIEVAL, func.file, stmt.line,
            "Search returns other users' stored content without an owner filter",
            f"This search runs across stored content with no filter for the caller or tenant, and the results are not redacted. {why}",
            item.entry, steps, 0.75 if written else 0.65,
        ))
        return True

    # -- spoofable identity
    def _spoof_header(self, item, func, i, t, trail) -> None:
        s = func.stmts[i]
        header = _SPOOF_HEADER.search(t).group(1)
        item.gaps.append(Gap(
            IDENTITY_SPOOF, func.file, s.line, f"Caller identity read from the {header} header"[:80],
            f"The caller's identity or role is taken from the `{header}` request header. Unless a trusted proxy always "
            "strips and resets that header, any caller can choose it.",
            item.entry, [*trail, Ref(func.file, s.line, "identity from header")], 0.6,
        ))

    def _spoofed(self, item, func, i, t, lhs, rhs, trail) -> None:
        s = func.stmts[i]
        if not _is_cond(t):
            return
        m = re.search(r"(?i)(?:params|query|body|args|form|GET|POST|json|data|values|cookies)(?:\.get\(\s*|\[\s*|\.)['\"]?(is_?admin|isAdmin|admin|role|user_?role|userRole|is_?staff|access_?level)['\"]?", t)
        if m and (_DENY.search(_following(func, i, 3)) or re.search(r"(?i)admin|true|1", t)):
            item.gaps.append(Gap(
                IDENTITY_SPOOF, func.file, s.line, f"Access decision based on caller-supplied {m.group(1)}"[:80],
                f"This access decision reads `{m.group(1)}` from the request, so the caller chooses their own privilege.",
                item.entry, [*trail, Ref(func.file, s.line, "privilege from request")], 0.75,
            ))


_COND_NOISE = re.compile(r"(?i)^(?:if|elif|else|not|and|or|is|in|None|null|undefined|True|False|true|false|str|int|String|Number|len|typeof|request|req|self|this|g|ctx|context|info|session|st|return|throw|raise|new|await|assert|res|status|json|send|abort|HTTPException|status_code|detail|error|message)$")


def _strip_noise(text: str) -> str:
    return re.sub(r"(?i)query_?(?:texts?|embeddings?|vector|str|string)|n_results|search_kwargs", "", text)


def _calls_in(text: str) -> list[tuple[str, str]]:
    out = []
    for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(", text):
        name = m.group(1)
        if name in {"if", "for", "while", "switch", "catch", "return", "function", "print", "len", "str", "int", "dict", "list", "isinstance", "await", "super"}:
            continue
        out.append((name, _args_at(text, m.end() - 1)))
        if len(out) > 12:
            break
    return out


def _input_name(text: str) -> str:
    m = _REQUEST_INPUT.search(text)
    if not m:
        return ""
    rest = text[m.end():]
    k = re.match(r"\s*\)?\s*(?:\??\.get(?:list)?\s*\(\s*|\[\s*|\(\s*)['\"]([\w-]+)['\"]|\s*\)?\??\.([A-Za-z_]\w*)(?!\s*\()", rest)
    if k:
        name = k.group(1) or k.group(2)
        if name not in {"get", "to_dict", "dict", "copy", "items", "keys", "values"}:
            return name
        k2 = re.match(r".{0,30}?['\"]([\w-]+)['\"]", rest)
        return k2.group(1) if k2 else ""
    if re.search(r"searchParams|formData|c\.req", m.group(0)):
        k = re.match(r"\s*['\"]([\w-]+)['\"]", rest)
        return k.group(1) if k else ""
    return ""


def _resource(call: str, args: str, text: str, name: str) -> str:
    m = re.search(r"(?i)\b(?:from|update|into)\s+['\"`]?(\w+)", text) if _SQL.search(text) else None
    if m:
        return m.group(1)
    for pat, hay in (
        (r"^\s*([A-Z]\w*)\s*,", args),
        (r"(\w+)\.(?:objects|query)\b", call),
        (r"(?:select|update|delete)\(\s*([A-Z]\w*)", text),
        (r"\.query\(\s*([A-Z]\w*)", text),
        (r"\.(?:from|table|collection|getCollection)\(\s*['\"](\w+)['\"]", text),
        (r"(?:TableName|table_name|Bucket|index)\s*[=:]\s*['\"]([\w-]+)['\"]", text),
    ):
        m = re.search(pat, hay)
        if m:
            return m.group(1)
    parts = [p for p in re.split(r"\??\.", call)[:-1] if p not in {"self", "this", "await", "db", "prisma", "models", "client", "ctx", "context"}]
    if parts:
        cand = re.sub(r"(?i)_?(?:repository|repo|collection|table|model|store|dao|crud)$", "", parts[-1])
        if cand and not re.fullmatch(r"(?i)session|sess|conn|cursor|cur|s3|res|redis|cache|storage|bucket|fs|promises|r|coll|col", cand):
            return cand
    base = re.sub(r"(?:_?(?:id|ids|pk|uuid|guid)|Id|ID|Ids)$", "", name)
    return base if base and base != name else ""


# ------------------------------------------------------------------ fail-open


def _fail_open(inv: Inventory) -> list[Gap]:
    gaps: list[Gap] = []
    for src in inv.sources.values():
        for func in src.funcs:
            spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", func.name).lower()
            if not re.search(r"auth(?!or)|verify_?(?:token|jwt|key|api|user|session|signature)|check_?(?:token|perm|access|key|api|user|session)|require_?(?:user|login|admin|key|token|perm)|current_?user|is_?allowed|has_?perm|validate_?(?:token|key|api|jwt)", spaced):
                continue
            if re.search(r"logout|author", spaced):
                continue
            if src.tree is not None and isinstance(func.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                gap = _py_fail_open(func)
            else:
                gap = _js_fail_open(func)
            if gap:
                gaps.append(gap)
    return gaps


def _lets_through(stmts: list[ast.stmt]) -> bool:
    for s in stmts:
        if isinstance(s, ast.Return):
            v = ast.unparse(s.value) if s.value is not None else "None"
            return v in {"True", "None"} or "call_next" in v or bool(re.search(r"(?i)anonymous|guest|admin|dev_?user|default_?user", v))
        if isinstance(s, ast.Expr) and "call_next" in ast.unparse(s):
            return True
    return False


def _py_fail_open(func: Func) -> Gap | None:
    assert func.node is not None
    for node in ast.walk(func.node):
        if isinstance(node, ast.ExceptHandler) and _lets_through(node.body):
            ret = next((ast.unparse(s.value) for s in node.body if isinstance(s, ast.Return) and s.value is not None), "")
            if ret or "call_next" in ast.unparse(node):
                if ret in {"None"}:
                    continue
                return Gap(AUTH_FAIL_OPEN, func.file, node.lineno, f"{func.name} allows access when the check errors"[:80],
                           f"When `{func.name}` hits an error, the handler lets the request through.", confidence=0.7)
        if isinstance(node, ast.If):
            test = ast.unparse(node.test)
            missing = re.fullmatch(r"(?:not\s+([\w.\[\]'\"()]+)|([\w.\[\]'\"()]+)\s+(?:is|==)\s+(?:None|''|False))", test)
            disabled = re.search(r"(?i)(?:disable|skip|bypass|no)_?auth|auth_?(?:disabled|off|bypass)|dev_?mode|debug", test) and not test.startswith("not ")
            subject = (missing.group(1) or missing.group(2)) if missing else ""
            if (subject and re.search(r"(?i)secret|api_?key|auth|password|jwks|issuer|expected|configured|settings|config|enabled|AUTH|KEY", subject)
                    and re.search(r"(?i)secret|expected|configured|settings|config|enabled|env|getenv|SERVER|APP_|[A-Z]{3,}_[A-Z_]+|required", subject)) or disabled:
                if _lets_through(node.body):
                    return Gap(AUTH_FAIL_OPEN, func.file, node.lineno, f"{func.name} skips authentication when a setting is off"[:80],
                               f"`{func.name}` lets every request through when `{test[:80]}`. A missing or mistaken setting turns authentication off.",
                               confidence=0.6, verdict="inconclusive" if disabled else "detector")
    return None


def _js_fail_open(func: Func) -> Gap | None:
    for i, s in enumerate(func.stmts):
        window = _following(func, i, 3)
        allow = re.search(r"return\s+(?:next\(\)|true)\b|(?<![\w.])next\(\)", window) and not re.search(r"next\(\s*\w|throw|40[13]", window)
        if not allow:
            continue
        if re.search(r"\bcatch\b", s.text):
            return Gap(AUTH_FAIL_OPEN, func.file, s.line, f"{func.name} allows access when the check errors"[:80],
                       f"When `{func.name}` hits an error, the catch block lets the request through.", confidence=0.7)
        if re.search(r"if\s*\(\s*!\s*(?:process\.env\.\w+|\w*(?:SECRET|Secret|secret|API_KEY|apiKey|expected|configured|authEnabled|AUTH_ENABLED)\w*)\s*\)", s.text) or re.search(r"(?i)if\s*\(.*(?:skip_?auth|disable_?auth|auth_?disabled|no_?auth|bypass_?auth)", s.text):
            return Gap(AUTH_FAIL_OPEN, func.file, s.line, f"{func.name} skips authentication when a setting is off"[:80],
                       f"`{func.name}` lets every request through when an auth setting is missing or disabled.", confidence=0.6)
    return None


# ------------------------------------------------------------------ driver


_LOGIN_FLOW = re.compile(r"(?i)(?:^|/)auth(?:/|$)|login|sign[-_]?in|sign[-_]?up|register|oauth|callback|token|webhook|sso|saml")


def _is_public(entry: Entry) -> bool:
    if entry.route and _PUBLIC_ROUTE.search(entry.route):
        return True
    name = entry.handler.name
    if _PUBLIC_NAME.match(name):
        return True
    if entry.kind == "http" and entry.route in {"", "/"} and entry.method in {"GET", "ANY"} and not _ANY_DATA.search(entry.handler.body):
        return True
    return False


def _ui_gate(inv: Inventory, checked: list[Checked]) -> Ref | None:
    """A login that only reveals part of the interface."""

    for item in checked:
        e, f = item.entry, item.entry.handler
        if e.framework in {"gradio", "dash"} and re.search(r"(?i)login|log_in|sign_?in|auth|password|passcode|unlock", f"{f.name} {' '.join(f.params)}"):
            if re.search(r"visible\s*=|interactive\s*=|gr\.update|display|\.update\(", f.body) or re.search(r"(?i)login|sign_?in|unlock|check_?(?:pass|auth|cred)", f.name):
                return Ref(f.file, f.start, f"login in {f.name} only changes the interface")
    for src in inv.sources.values():
        if src.lang == "js":
            m = re.search(r"<(?:PrivateRoute|ProtectedRoute|RequireAuth|AuthGuard|Protected)\b", src.code)
            if m:
                return Ref(src.path, src.code.count("\n", 0, m.start()) + 1, "client-side route guard")
    return None


def analyze_sources(texts: dict[str, str]) -> Analysis:
    inv = build_inventory(texts)
    result = Analysis(inv)
    if not inv.entries:
        result.gaps = _fail_open(inv)
        return result
    engine = _Engine(inv)
    for entry in inv.entries:
        item = Checked(entry)
        engine.authenticate(item)
        engine.walk(item, "scan")
        result.checked.append(item)
    for item in result.checked:
        engine.walk(item, "check")

    ui = _ui_gate(inv, result.checked)
    any_auth = any(c.guards for c in result.checked) or any(c.entry.partial_guard for c in result.checked)
    unguarded: list[Checked] = []
    # With no notion of separate users anywhere, the missing login is the finding.
    multi_user = any_auth or bool(engine.owned_models) or any(
        c.entry.kind in {"graphql", "tool", "function"} or _IDENTITY.search(c.entry.handler.body) for c in result.checked
    )
    for item in result.checked:
        e = item.entry
        if not multi_user:
            item.gaps = [g for g in item.gaps if g.rule != IDOR or g.owned]
        for f in item.path:
            result.reach.setdefault(f.key, _plain(e.handler.name))
        if _is_public(e) and (not item.guards or (_LOGIN_FLOW.search(e.route) and all(g.note == "inline auth check" for g in item.guards))):
            item.status = "public"
            # Sign-in and similar flows look records up before anyone is known.
            item.gaps = [g for g in item.gaps if g.rule == IDENTITY_SPOOF and not _PUBLIC_NAME.match(e.handler.name)]
            continue
        if ui is not None and e.handler.file == ui.file and e.handler.start == ui.line:
            item.status = "public"
            item.gaps = []
            continue
        sensitive = item.touches_data or bool(_SENSITIVE_NAME.search(f"{e.route} {e.handler.name}") and (e.method not in {"GET", "CALLBACK", "PAGE"} or item.touches_data))
        if item.guards:
            item.status = "protected"
        elif sensitive and e.kind not in {"tool", "function", "graphql"}:
            unguarded.append(item)
        # The model sees only what these checks left open. Settled gaps go to verify.
        takes_input = bool(e.inputs or _REQUEST_INPUT.search(e.handler.body))
        settled = any(g.verdict == "detector" for g in item.gaps)
        if item.admin:
            item.review = False
        elif item.notes:
            item.review = True
        elif settled or (item.status == "gap" and not takes_input):
            item.review = False
        elif item.touches_data and takes_input:
            item.review = not item.scoped
        else:
            item.review = bool(sensitive and not item.guards and item.status != "gap")

    if unguarded and (any_auth or ui is not None):
        groups: dict[tuple[str, str], list[Checked]] = {}
        for item in unguarded:
            e = item.entry
            # One finding per UI app; HTTP routes are reported one by one up to a limit.
            groups.setdefault((e.framework, e.file) if e.kind in {"callback", "page"} else (e.file, str(e.line) + e.label), []).append(item)
        if len(groups) > 25:
            merged: dict[tuple[str, str], list[Checked]] = {}
            for item in unguarded:
                merged.setdefault((item.entry.framework, item.entry.file), []).append(item)
            groups = merged
        for members in groups.values():
            first = members[0]
            e = first.entry
            more = f" The same applies to {len(members) - 1} more entry point(s) in this file: " + ", ".join(m.entry.label for m in members[1:6]) + "." if len(members) > 1 else ""
            trail = [Ref(e.file, e.line, e.label)]
            if e.partial_guard is not None:
                rule, title = AUTH_MISSING, f"Auth middleware does not cover {e.label}"
                detail = f"Authentication middleware at {e.partial_guard.file}:{e.partial_guard.line} only covers some paths, and {e.label} is outside them."
                trail.append(e.partial_guard)
            elif ui is not None and (e.kind in {"callback", "page"} or not any_auth):
                rule, title = AUTH_UI_ONLY, f"Login only gates the interface for {e.label}"
                detail = (f"The login at {ui.file}:{ui.line} controls what the interface shows, but {e.label} runs on the server "
                          "without checking who is calling. A caller can invoke it directly.")
                trail.append(ui)
            else:
                rule, title = AUTH_MISSING, f"No authentication on {e.label}"
                detail = f"{e.label} reaches application data without an authentication check, while other entry points in this application require one."
            gap = Gap(rule, e.file, e.line, title if len(title) <= 80 else "No authentication on a sensitive entry point", detail + more, e, trail, 0.7)
            first.gaps.insert(0, gap)
            for m in members:
                m.status = "gap"
    elif unguarded:
        first = unguarded[0]
        e = first.entry
        labels = ", ".join(m.entry.label for m in unguarded[:6]) + (" and others" if len(unguarded) > 6 else "")
        first.gaps.insert(0, Gap(
            AUTH_ABSENT, e.file, e.line, "No authentication found for this application's entry points",
            f"{len(unguarded)} entry point(s) reach application data and no authentication was found in this repository: {labels}. "
            "Confirm whether a gateway or proxy in front of the application enforces it.",
            e, [Ref(e.file, e.line, e.label)], 0.5, "inconclusive",
        ))
        for m in unguarded:
            m.status = "gap"

    seen: set[tuple[str, str, int]] = set()
    for item in result.checked:
        if item.gaps:
            item.status = "gap"
        for gap in item.gaps:
            key = (gap.rule, gap.file, gap.line)
            if key not in seen:
                seen.add(key)
                result.gaps.append(gap)
    for gap in _fail_open(inv):
        result.gaps.append(gap)
    result.private_data = sorted(engine.owned_models | set(engine.user_stores))[:20]
    return result


_cache_lock = threading.Lock()
_cache: dict[str, Analysis] = {}


def analyze(repo: Path, paths: list[str], scope_config: ScopeConfig | None = None) -> Analysis:
    """Analyze product code under ``repo``. Results are reused while files are unchanged."""

    root = Path(repo).resolve()
    wanted = (".py", *JS_EXTS, ".java", ".kt", ".cs", ".go", ".rb", ".php", ".rs")
    candidates = sorted({p.replace("\\", "/") for p in paths if p.endswith(wanted)})
    globs = [list(getattr(scope_config, f"{r}_globs")) for r in ("product", "test", "vendor", "generated")] if scope_config else []
    h = hashlib.sha256(f"{root}|{globs if any(globs) else ''}".encode())
    for p in candidates:
        try:
            st = (root / p).stat()
        except OSError:
            continue
        h.update(f"{p}|{st.st_size}|{st.st_mtime_ns}\n".encode())
    key = h.hexdigest()
    with _cache_lock:
        if key in _cache:
            return _cache[key]
    attrs = load_gitattributes(root)
    chosen = [p for p in candidates if classify_role(p, gitattributes=attrs, config=scope_config) == "product"]
    texts = read_sources(root, chosen)
    texts = {p: t for p, t in texts.items() if classify_role(p, text=t[:2048], gitattributes=attrs, config=scope_config) == "product"}
    try:
        result = analyze_sources(texts)
    except Exception:  # a parser surprise in one repository must not fail the scan
        import logging

        logging.getLogger(__name__).warning("access-control analysis failed", exc_info=True)
        result = Analysis(Inventory())
        result.inventory.unsupported["access analysis (internal error)"] = ""
    with _cache_lock:
        if len(_cache) > 4:
            _cache.clear()
        _cache[key] = result
    return result


_REPAIRS = {
    AUTH_MISSING: ("high", "Require authentication on the server for this entry point, preferably as a default on the app or router so new routes inherit it. List the few public routes explicitly."),
    AUTH_UI_ONLY: ("high", "Enforce the login on the server for every request. For Gradio pass auth= to launch() or auth_dependency= to mount_gradio_app(); elsewhere check the session in middleware or in each handler."),
    AUTH_ABSENT: ("medium", "Confirm where callers are authenticated. If nothing in front of the application does it, add authentication middleware that covers every entry point by default."),
    AUTH_FAIL_OPEN: ("high", "Deny the request when the auth check errors or its configuration is missing, and refuse to start without that configuration."),
    IDENTITY_SPOOF: ("high", "Take identity and role from a verified session or signed token on the server. Ignore identity values the caller can set."),
    IDOR: ("high", "Scope the lookup to the authenticated caller or tenant in the query itself, or check ownership or permission on the loaded record before using it. Return 404 or 403 when it does not match."),
    RETRIEVAL: ("high", "Store the owner or tenant with each record and filter every search by the authenticated caller. If results are meant to be shared, return only approved, de-identified fields."),
}


def describe_path(gap: Gap) -> str:
    steps = []
    if gap.entry is not None:
        steps.append(f"{gap.entry.label} ({gap.entry.file}:{gap.entry.line})")
    for ref in gap.trail:
        if gap.entry is not None and ref.file == gap.entry.file and ref.line == gap.entry.line and ref.note == gap.entry.label:
            continue
        steps.append(f"{ref.note} ({ref.file}:{ref.line})")
    return " -> ".join(steps)


def access_findings(result: Analysis) -> list[Finding]:
    out = []
    for gap in result.gaps:
        severity, repair = _REPAIRS[gap.rule]
        path = describe_path(gap)
        description = gap.detail + (f" Request path: {path}." if path else "")
        out.append(Finding(
            rule_id=gap.rule,
            control_family="access-control",
            severity=severity,  # type: ignore[arg-type]
            title=gap.title,
            file=gap.file,
            line=max(1, gap.line),
            description=redact(description)[:1500],
            remediation=repair,
            snippet=redact(result.inventory.line(gap.file, gap.line).strip())[:240],
            confidence=gap.confidence,
            verdict=gap.verdict,  # type: ignore[arg-type]
        ))
    return out


def is_access_finding(finding: Finding) -> bool:
    """True for findings about who may reach a handler or its data."""

    if finding.rule_id in ACCESS_RULES or finding.rule_id in MODEL_ACCESS_RULES or finding.rule_id == LEGACY_IDOR:
        return True
    return finding.origin == "assessment" and (finding.control_family == "access-control" or finding.playbook == "access-control")


def path_refs(description: str) -> list[tuple[str, int]]:
    m = description.find("Request path: ")
    if m < 0:
        return []
    return [(f, int(n)) for f, n in re.findall(r"\(([^()\s]+):(\d+)\)", description[m:])]


_CONTROL_WORDS = re.compile(
    r"(?i)auth(?!or\b)|login|session|token|jwt|owner|tenant|user|account|member|role|admin|staff|perm|polic|acl|"
    r"guard|protect|secur|require|allow|deny|forbid|40[134]|public|redact|anonymi|sanitiz|mask|org|workspace|team|"
    r"principal|identity|caller|scope|depends|middleware|can_?[a-z]|access|rls|verify|private"
)


def cites_control(repo: Path, finding: Finding, file: str, line: int) -> bool:
    """Whether a cited line plausibly names the control that answers an access finding."""

    target = Path(repo) / file
    from silentblue.paths import is_reparse_point, is_within

    if not is_within(repo, target) or is_reparse_point(target):
        return False
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    if not 1 <= line <= len(lines) or not lines[line - 1].strip():
        return False
    text = lines[line - 1]
    if text.strip().startswith(("#", "//")):
        return False
    if file == finding.file and line == finding.line:
        # The flagged line itself only counts when the control is inside that statement.
        return bool(_IDENTITY.search(text) or _POLICY_CALL.search(text) or re.search(r"(?i)owner|tenant|user_?id|is_?public", text))
    return bool(_CONTROL_WORDS.search(text))


# ------------------------------------------------------------------ coverage and packets

_MAX_LISTED = 500


def review_candidates(result: Analysis) -> list[Checked]:
    """Unresolved entry points, most doubtful first."""

    rows = [c for c in result.checked if c.review and c.status != "public"]
    return sorted(rows, key=lambda c: (not c.notes, bool(c.guards), c.entry.file, c.entry.line))


def access_coverage(
    result: Analysis,
    findings: list[Finding] | None = None,
    reviews: dict[str, str] | None = None,
    *,
    model_review: bool = False,
) -> AccessCoverage | None:
    if not result.checked and not result.inventory.unsupported:
        return None
    reviews = reviews or {}
    live = None
    if findings is not None:
        live = [(f.file, n) for f in findings if is_access_finding(f) for n in (f.line, *f.also_at)]
    counts = {"protected": 0, "public": 0, "gap": 0, "no_data": 0, "not_reviewed": 0}
    rows: list[AccessEntry] = []
    for item in result.checked:
        e = item.entry
        outcome = reviews.get(item.key, "")
        status = {"open": "no_data"}.get(item.status, item.status)
        note = "; ".join(item.notes)
        if live is not None:
            here = any(_on_path(item, f, n) for f, n in live)
            if here:
                status = "gap"
            elif status == "gap" and item.gaps:
                status = "protected" if item.guards else "no_data"
                note = note or "The reported gap was cleared."
        if outcome == "gap":
            status = "gap"
        elif outcome == "public" and status != "gap":
            status = "public"
        elif outcome.startswith("unknown"):
            note = outcome.partition(":")[2].strip() or "The model could not decide."
            if status != "gap":
                status = "not_reviewed"
        elif not outcome and model_review and item.review and status != "gap":
            status = "not_reviewed"
        counts[status] += 1
        rows.append(AccessEntry(
            label=redact(e.label), framework=e.framework, file=e.file, line=max(1, e.line), status=status,  # type: ignore[arg-type]
            guards=[redact(f"{g.note} ({g.file}:{g.line})") for g in item.guards[:4]], note=redact(note)[:300],
        ))
    order = {"gap": 0, "not_reviewed": 1, "no_data": 2, "public": 3, "protected": 4}
    rows.sort(key=lambda r: (order[r.status], r.file, r.line))
    principals = []
    if any(c.guards for c in result.checked):
        principals.append("authenticated users")
    if any(c.admin for c in result.checked):
        principals.append("administrators")
    if any(not c.guards for c in result.checked):
        principals.append("anonymous callers")
    return AccessCoverage(
        total=len(result.checked), protected=counts["protected"], public=counts["public"], gaps=counts["gap"],
        no_data=counts["no_data"], not_reviewed=counts["not_reviewed"],
        review_candidates=len(review_candidates(result)),
        reviewed=sum(1 for c in result.checked if c.key in reviews),
        frameworks=sorted({c.entry.framework for c in result.checked}),
        unsupported=dict(result.inventory.unsupported),
        principals=principals, private_data=result.private_data, entries=rows[:_MAX_LISTED],
    )


def _on_path(item: Checked, file: str, line: int) -> bool:
    e = item.entry
    if (e.file, e.line) == (file, line) or any((g.file, g.line) == (file, line) for g in item.gaps):
        return True
    return any(f.file == file and f.start <= line <= f.end for f in (item.path or [e.handler]))


def path_for(result: Analysis, file: str, line: int) -> Checked | None:
    for item in result.checked:
        if (item.entry.file, item.entry.line) == (file, line) or any((g.file, g.line) == (file, line) for g in item.gaps):
            return item
    return next((item for item in result.checked if _on_path(item, file, line)), None)


def path_packet(result: Analysis, item: Checked, max_bytes: int = 7000) -> tuple[str, set[tuple[str, int]]]:
    """The code on one request path: registration, guards, handler, and helpers."""

    inv, e = result.inventory, item.entry
    shown: set[tuple[str, int]] = set()
    guards = ", ".join(f"{g.note} ({g.file}:{g.line})" for g in item.guards) or "none found by static checks"
    head = [f"Entry point: {e.label} [{e.framework} {e.kind}] at {e.file}:{e.line}",
            f"Handler: {e.handler.name} ({e.handler.file}:{e.handler.start})",
            f"Auth checks found: {guards}"]
    if e.partial_guard is not None:
        head.append(f"Middleware elsewhere covers only some paths ({e.partial_guard.file}:{e.partial_guard.line})")
    head += [f"Open question: {n}" for n in item.notes]
    head += [f"Already reported: {g.rule} at {g.file}:{g.line}" for g in item.gaps]
    spans: list[tuple[str, int, int, str]] = [(e.file, e.line - 2, e.line + 3, "registration")]
    for g in [*item.guards[:3], *([e.partial_guard] if e.partial_guard else [])]:
        fn = inv.enclosing(g.file, g.line)
        spans.append((g.file, fn.start, min(fn.end, fn.start + 40), "auth check") if fn else (g.file, g.line - 3, g.line + 6, "auth check"))
    funcs = item.path or [e.handler]
    # Helpers that touch data matter more than formatting helpers.
    funcs = [funcs[0], *sorted(funcs[1:], key=lambda f: not (_ANY_DATA.search(f.body) or _VECTOR_SEARCH.search(f.body)))[:5]]
    for n, f in enumerate(funcs):
        spans.append((f.file, f.start, min(f.end, f.start + (120 if n == 0 else 60)), "handler" if n == 0 else f"called: {f.name}"))
    for g in item.gaps:
        for ref in g.trail:
            spans.append((ref.file, ref.line - 5, ref.line + 8, ref.note))
    out = ["\n".join(head)]
    used = len(out[0])
    for file, start, end, label in spans:
        src = inv.sources.get(file)
        if src is None:
            continue
        start, end = max(1, start), min(len(src.lines), end)
        nums = [n for n in range(start, end + 1) if (file, n) not in shown]
        if not nums:
            continue
        block = [f"--- {file}:{nums[0]}-{nums[-1]} ({label}) ---"]
        for n in nums:
            row = f"{n}|{redact(src.lines[n - 1])[:240]}"
            if used + len(row) > max_bytes:
                break
            used += len(row) + 1
            shown.add((file, n))
            block.append(row)
        if len(block) > 1:
            out.append("\n".join(block))
    return "\n\n".join(out), shown
