// Only the experimental Gateway issues these versioned asset URLs.
use super::{Authorized, Bytes, HeaderValue, Response, StatusCode, Value, header, response};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;

pub(super) const PREFIX: &str = "/_vmnook/";
const FILES: usize = 7;

#[derive(Default)]
pub(super) struct Cache {
    draft: Option<Bundle>,
    issued: VecDeque<Bundle>,
}

#[derive(Clone)]
pub(super) struct Binding {
    process: Value,
    generation: String,
    principal: String,
}

#[derive(Clone)]
struct Bundle {
    binding: Binding,
    prefix: String,
    expected: HashSet<String>,
    files: HashMap<String, Asset>,
}

#[derive(Clone)]
struct Asset {
    mime: HeaderValue,
    gzip: Bytes,
    tag: HeaderValue,
}

impl Asset {
    fn new(mime: HeaderValue, data: &[u8]) -> Option<Self> {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(data).ok()?;
        let gzip = z.finish().ok()?;
        let tag = HeaderValue::from_str(&format!(
            "\"{}-{}\"",
            digest(mime.as_bytes()),
            digest(&gzip)
        ))
        .ok()?;
        Some(Self {
            mime,
            gzip: gzip.into(),
            tag,
        })
    }

    fn serve(&self) -> Response {
        let mut r = response(StatusCode::OK, self.mime.clone(), self.gzip.clone());
        r.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        r.headers_mut()
            .insert("x-bench-static", HeaderValue::from_static("1"));
        r
    }
}

impl Binding {
    pub(super) fn new(user: &Authorized, process: &Value) -> Self {
        Self {
            process: process.clone(),
            generation: user.generation.clone(),
            principal: user.principal.clone(),
        }
    }

    pub(super) fn matches(&self, user: &Authorized, process: &Value) -> bool {
        self.process == *process
            && self.generation == user.generation
            && self.principal == user.principal
    }
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// The pinned document names each plugin bundle twice, once in HTML and
// once in the boot manifest. Leave other, lazy DSH resources alone.
fn version_document(data: Vec<u8>, prefix: &str) -> Option<(Vec<u8>, HashSet<String>)> {
    let source = String::from_utf8(data).ok()?;
    let tags = regex::Regex::new(r#"(?:src|href)="((?:\./assets/|plugins/\?\?)[^"]+)""#).ok()?;
    let mut html = source.clone();
    let mut expected = HashSet::new();
    for tag in tags.captures_iter(&source) {
        let link = &tag[1];
        let raw = link.trim_start_matches("./").replace("&amp;", "&");
        let target = format!("/{raw}");
        if !expected.insert(target.clone()) {
            return None;
        }
        let quoted = format!("\"{link}\"");
        if source.matches(&quoted).count() != 1 {
            return None;
        }
        html = html.replacen(
            &quoted,
            &format!("\"{prefix}{}\"", link.trim_start_matches("./")),
            1,
        );
        if raw.starts_with("plugins/") {
            let url = format!("\"url\":\"{raw}\"");
            if source.matches(&url).count() != 1 {
                return None;
            }
            html = html.replacen(&url, &format!("\"url\":\"{prefix}{raw}\""), 1);
        }
    }
    (expected.len() == FILES).then_some((html.into_bytes(), expected))
}

struct Candidate {
    asset: Asset,
    document: Option<(String, HashSet<String>)>,
}

fn prepare(target: &str, data: &[u8], mime: HeaderValue, name: &str) -> Option<Candidate> {
    let hash = digest(data);
    let pinned: HashMap<String, String> =
        serde_json::from_str(include_str!("../bench04.json")).ok()?;
    let rev = regex::Regex::new(r#"(&amp;rev=|&rev=|\?rev=|"rev":")[a-f0-9]{12}"#).ok()?;
    let key = rev.replace_all(target, "$1~");
    if pinned.get(target) != Some(&hash) {
        if data.len() >= 6_000_000 || !(target == "/" || target.starts_with("/plugins/")) {
            return None;
        }
        let versions: HashMap<String, String> =
            serde_json::from_str(include_str!("../versions.json")).ok()?;
        let expected = versions.get(key.as_ref())?;
        let normalized = rev.replace_all(std::str::from_utf8(data).ok()?, "$1~");
        if digest(normalized.as_bytes()) != *expected {
            return None;
        }
    }
    let edits: HashMap<String, Vec<(String, String)>> =
        serde_json::from_str(include_str!("../edits.json")).ok()?;
    let mut result = data.to_vec();
    if let Some(steps) = edits.get(key.as_ref()) {
        let mut text = String::from_utf8(result).ok()?;
        for (from, to) in steps {
            if text.matches(from.as_str()).count() != 1 {
                return None;
            }
            text = text.replacen(from.as_str(), to, 1);
        }
        result = text.into_bytes();
    }
    let document = if target == "/" {
        let prefix = format!("{PREFIX}{hash}/");
        let (mut bytes, expected) = version_document(result, &prefix)?;
        super::add_workspace_controls(&mut bytes, name);
        result = bytes;
        Some((prefix, expected))
    } else {
        None
    };
    Some(Candidate {
        asset: Asset::new(mime, &result)?,
        document,
    })
}

pub(super) fn record(
    cache: &std::sync::Mutex<Cache>,
    user: &Authorized,
    process: &Value,
    target: &str,
    data: &[u8],
    mime: HeaderValue,
    name: &str,
) -> bool {
    // No hashing, parsing or compression under the cache mutex.
    let candidate = prepare(target, data, mime, name);
    let mut cache = cache.lock().unwrap();
    // Lazy resources (e.g. the terminal) are outside the boot manifest.
    // They neither join the bundle nor invalidate it.
    if target != "/"
        && !cache
            .draft
            .as_ref()
            .is_some_and(|b| b.expected.contains(target))
    {
        return false;
    }
    let Some(candidate) = candidate else {
        cache.draft = None;
        return false;
    };
    if let Some((prefix, expected)) = candidate.document {
        cache.draft = Some(Bundle {
            binding: Binding::new(user, process),
            prefix,
            expected,
            files: HashMap::from([("/".to_string(), candidate.asset)]),
        });
        return true;
    }
    if let Some(bundle) = cache.draft.as_mut()
        && bundle.binding.matches(user, process)
    {
        bundle.files.insert(target.to_owned(), candidate.asset);
        return true;
    }
    cache.draft = None;
    false
}

impl Cache {
    pub(super) fn page(&mut self, user: &Authorized, process: &Value) -> Option<Response> {
        let bundle = self.draft.as_ref()?;
        if !bundle.binding.matches(user, process) || bundle.files.len() != FILES + 1 {
            return None;
        }
        let page = bundle.files.get("/")?.serve();
        if !self
            .issued
            .iter()
            .any(|b| b.binding.matches(user, process) && b.prefix == bundle.prefix)
        {
            // Keep the preceding kit for an overlapping navigation. Eviction
            // can only cause a miss, never a fall-through to unmodified JS.
            self.issued.push_front(bundle.clone());
            self.issued.truncate(2);
        }
        Some(page)
    }

    pub(super) fn asset(&self, user: &Authorized, process: &Value, path: &str) -> Option<Response> {
        let bundle = self
            .issued
            .iter()
            .find(|b| b.binding.matches(user, process) && path.starts_with(&b.prefix))?;
        let target = &path[bundle.prefix.len() - 1..];
        if !bundle.expected.contains(target) {
            return None;
        }
        let asset = bundle.files.get(target)?;
        let mut response = asset.serve();
        response
            .extensions_mut()
            .insert(PrivateFile(asset.tag.clone()));
        Some(response)
    }
}

// Only issued, versioned files get this internal marker, after the normal
// auth, assignment, live-process and manifest checks. Never trust a wire header.
#[derive(Clone)]
struct PrivateFile(HeaderValue);

fn matches_etag(validators: &[HeaderValue], tag: &HeaderValue) -> bool {
    if let [value] = validators
        && value.as_bytes().trim_ascii() == b"*"
    {
        return true;
    }
    // Commas inside an opaque tag are data. Only split after the closing quote.
    let mut matched = false;
    for value in validators {
        let mut rest = value.as_bytes().trim_ascii();
        while !rest.is_empty() {
            if let Some(next) = rest.strip_prefix(b",") {
                rest = next.trim_ascii_start();
                continue;
            }
            let strong = rest.strip_prefix(b"W/").unwrap_or(rest);
            let Some(opaque) = strong.strip_prefix(b"\"") else {
                return false;
            };
            let Some(end) = opaque.iter().position(|&b| b == b'"') else {
                return false;
            };
            if opaque[..end].iter().any(|&b| b <= b' ' || b == 0x7f) {
                return false;
            }
            let (candidate, tail) = strong.split_at(end + 2);
            matched |= candidate == tag.as_bytes();
            rest = tail.trim_ascii_start();
            if !rest.is_empty() && !rest.starts_with(b",") {
                return false;
            }
        }
    }
    matched
}

pub(super) fn browser_cache(response: &mut Response, validators: &[HeaderValue]) -> &'static str {
    let Some(PrivateFile(tag)) = response.extensions_mut().remove::<PrivateFile>() else {
        return "no-store";
    };
    if matches_etag(validators, &tag) {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        *response.body_mut() = super::Body::empty();
        response.headers_mut().remove("x-bench-static");
        for key in [
            header::CONTENT_TYPE,
            header::CONTENT_ENCODING,
            header::CONTENT_LENGTH,
        ] {
            response.headers_mut().remove(key);
        }
    }
    let h = response.headers_mut();
    h.insert(header::ETAG, tag);
    h.insert(
        header::VARY,
        HeaderValue::from_static("Accept-Encoding, Cookie, Authorization"),
    );
    "private, no-cache, must-revalidate"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::server::{Authorized, Client, Method};

    fn user(name: &str, generation: &str) -> Authorized {
        Authorized {
            client: Client {
                credential: String::new(),
                remote: "127.0.0.1".parse().unwrap(),
                method: Method::GET,
            },
            principal: name.to_owned(),
            generation: generation.to_owned(),
        }
    }

    #[test]
    fn versioned_links_match_the_boot_manifest_and_keep_lazy_urls() {
        let page = r#"<link href="plugins/??a,b&amp;rev=abc"><script>{"url":"plugins/??a,b&rev=abc","lazy":"plugins/??other"}</script>"#;
        let mut html = page.to_string();
        for n in 0..6 {
            html.push_str(&format!("<link href=\"./assets/{n}.js\">"));
        }
        let prefix = "/_vmnook/bundle/";
        let (bytes, paths) = version_document(html.clone().into_bytes(), prefix).unwrap();
        let data = String::from_utf8(bytes).unwrap();
        assert_eq!(paths.len(), FILES);
        assert!(paths.contains("/plugins/??a,b&rev=abc"));
        assert_eq!(data.matches("/_vmnook/bundle/plugins/??a,b").count(), 2);
        assert_eq!(data.matches("/_vmnook/bundle/assets/").count(), 6);
        assert!(data.contains("\"plugins/??other\""));
        assert!(
            version_document(html.replace("a,b&rev", "a,b&old").into_bytes(), prefix).is_none()
        );
        assert!(version_document(page.as_bytes().to_vec(), prefix).is_none());
    }

    #[test]
    fn browser_revalidation_only_for_registered_files() {
        let asset = Asset::new(HeaderValue::from_static("text/javascript"), b"alpha").unwrap();
        let other = Asset::new(asset.mime.clone(), b"beta").unwrap();
        let mime = Asset::new(HeaderValue::from_static("text/css"), b"alpha").unwrap();
        assert_ne!(asset.tag, other.tag);
        assert_ne!(asset.tag, mime.tag);
        let mut doc = asset.serve();
        doc.headers_mut().insert(header::ETAG, asset.tag.clone());
        assert_eq!(browser_cache(&mut doc, &[asset.tag.clone()]), "no-store");
        assert_eq!(doc.status(), StatusCode::OK);
        let weak = HeaderValue::from_str(&format!("W/{}", asset.tag.to_str().unwrap())).unwrap();
        let many = HeaderValue::from_str(&format!(
            " {}, {}",
            other.tag.to_str().unwrap(),
            asset.tag.to_str().unwrap()
        ))
        .unwrap();
        for (tags, code) in [
            (vec![], 200),
            (vec![HeaderValue::from_static(r#""x,*,y""#)], 200),
            (vec![HeaderValue::from_static(r#"W/"x,*,y""#)], 200),
            (vec![HeaderValue::from_static(r#""x", *"#)], 200),
            (
                vec![HeaderValue::from_static(r#""x,y""#), asset.tag.clone()],
                304,
            ),
            (
                vec![
                    HeaderValue::from_str(&format!(r#""x,y", W/{}"#, asset.tag.to_str().unwrap()))
                        .unwrap(),
                ],
                304,
            ),
            (vec![other.tag.clone()], 200),
            (vec![mime.tag], 200),
            (vec![weak], 304),
            (vec![many], 304),
            (vec![other.tag, asset.tag.clone()], 304),
            (vec![HeaderValue::from_static("*")], 304),
        ] {
            let mut r = asset.serve();
            r.extensions_mut().insert(PrivateFile(asset.tag.clone()));
            assert_eq!(
                browser_cache(&mut r, &tags),
                "private, no-cache, must-revalidate"
            );
            assert_eq!(r.status().as_u16(), code);
            assert_eq!(r.headers()[header::ETAG], asset.tag);
            assert_eq!(r.headers().contains_key("x-bench-static"), code == 200);
            assert_eq!(
                r.headers().contains_key(header::CONTENT_ENCODING),
                code == 200
            );
        }
    }

    fn draft(pid: &Value) -> (Cache, Asset) {
        let mut cache = Cache::default();
        let asset = Asset::new(HeaderValue::from_static("text/javascript"), b"v1").unwrap();
        let mut bundle = Bundle {
            binding: Binding::new(&user("a", "one"), pid),
            prefix: "/_vmnook/v/".into(),
            expected: HashSet::new(),
            files: HashMap::from([("/".into(), asset.clone())]),
        };
        for i in 0..FILES {
            let path = format!("/assets/{i}");
            bundle.expected.insert(path.clone());
            bundle.files.insert(path, asset.clone());
        }
        cache.draft = Some(bundle);
        (cache, asset)
    }

    #[test]
    fn lazy_terminal_does_not_evict_or_join_the_boot_bundle() {
        let pid = Value::from(42);
        let owner = user("a", "one");
        let cache = std::sync::Mutex::new(draft(&pid).0);
        let record_unverified = |path| {
            record(
                &cache,
                &owner,
                &pid,
                path,
                b"unverified",
                HeaderValue::from_static("text/javascript"),
                "latency",
            )
        };
        let plugin = "/plugins/@deepseek-ai/dsh-client-ui-sidebar-terminal/client.js";
        assert!(!record_unverified(plugin));
        {
            let mut cached = cache.lock().unwrap();
            assert!(cached.page(&owner, &pid).is_some());
            assert!(
                cached
                    .asset(&owner, &pid, &format!("/_vmnook/v{plugin}"))
                    .is_none()
            );
            assert!(cached.asset(&owner, &pid, "/_vmnook/v/assets/0").is_some());
        }
        assert!(!record_unverified("/assets/0"));
        assert!(cache.lock().unwrap().page(&owner, &pid).is_none());
    }

    #[tokio::test]
    async fn conditional_get_rechecks_process_assignment_and_access() {
        use crate::gateway::server::{self, Auth, Gateway, Host, Identity};
        use crate::platform::{write_atomic, write_json};
        use serde_json::json;
        use std::sync::Arc;
        use tokio::sync::Semaphore;

        // VM ownership checks require the Linux root test container.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let host = Host {
            vms: base.join("vms"),
            config: base.join("vm-lifecycle.json"),
            gateway: base.to_owned(),
            ..Host::default()
        };
        let root = host.vms.join("latency");
        std::fs::create_dir_all(root.join(".lifecycle")).unwrap();
        write_json(&host.config, &json!({"vms":{"latency":{}}})).unwrap();
        let metadata = root.join("vm.json");
        let mut meta = crate::network::addresses(0).unwrap();
        meta["name"] = json!("latency");
        meta["slot"] = json!(0);
        meta["assignment_generation"] = json!("one");
        write_json(&metadata, &meta).unwrap();
        write_json(
            &root.join("firecracker.json"),
            &json!({"network-interfaces":[{
                "iface_id":"net1", "host_dev_name":meta["tap"], "guest_mac":meta["mac"]
            }]}),
        )
        .unwrap();
        let registry = root.join(".lifecycle/registry.json");
        let pid = json!(["boot", 1, "10"]);
        let running = json!({"phase":"running","process":pid});
        write_json(&registry, &running).unwrap();

        let store = base.join("users.yaml");
        let key = base.join("key");
        write_atomic(&key, &[7; 32], 0o600).unwrap();
        let mut hash = [0; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(600_000).unwrap(),
            &[0; 16],
            b"fixture",
            &mut hash,
        );
        let verifier = format!(
            "pbkdf2-sha256$600000${}${}",
            crate::identity::hex(&[0; 16]),
            crate::identity::hex(&hash)
        );
        let mut users = json!({"a":{"password_hash":verifier,"vms":["latency"]}});
        write_json(&store, &users).unwrap();
        let origin = "https://localhost";
        let identity = Identity::open(&store, &key, origin, "latency").unwrap();
        let cookie = format!(
            "{}={}",
            identity.cookie_name,
            identity.login("a", "fixture").unwrap()
        );

        let (mut cache, _) = draft(&pid);
        cache.page(&user("a", "one"), &pid).unwrap();
        let app = Arc::new(Gateway {
            name: "latency".into(),
            host,
            origin: origin.into(),
            auth: Auth::Accounts(identity),
            terminal_user: None,
            approval_user: None,
            config_path: base.join("gateway.json"),
            socket: base.join("guest.sock"),
            upstream: Default::default(),
            event_clients: Default::default(),
            startup: Default::default(),
            startup_done: Default::default(),
            trial_files: Some(cache.into()),
            login_slots: Arc::new(Semaphore::new(2)),
            upload_slots: Semaphore::new(2),
            invalid_audit: Default::default(),
        });
        let request = |path: &str, etag: Option<&HeaderValue>| {
            let mut req = axum::http::Request::builder()
                .uri(path)
                .header(header::HOST, "localhost")
                .header(header::COOKIE, cookie.as_str())
                .header(header::ACCEPT_ENCODING, "gzip");
            if let Some(tag) = etag {
                req = req.header(header::IF_NONE_MATCH, tag.clone());
            }
            server::handle(
                server::State(app.clone()),
                server::ConnectInfo("127.0.0.1:3000".parse().unwrap()),
                req.body(server::Body::empty()).unwrap(),
            )
        };
        // Keep readiness pending. A matching tab must get the UI on the
        // first poll, without waiting for a notification or starting a VM.
        use futures_util::FutureExt;
        use server::{Mode, Startup};
        let pending = |binding: Option<Binding>| {
            *app.startup.lock().unwrap() = Some(Startup::Starting(
                Mode::Resume,
                std::time::Instant::now(),
                binding.map(|binding| server::ResumePages { binding, issued: 0 }),
            ));
        };
        let page = || request("/", None).now_or_never();
        pending(None);
        assert!(page().is_none()); // disk restore
        for other in [user("b", "one"), user("a", "two")] {
            pending(Some(Binding::new(&other, &pid)));
            assert!(page().is_none());
        }
        pending(Some(Binding::new(
            &user("a", "one"),
            &json!(["boot", 2, "20"]),
        )));
        assert!(page().is_none());
        pending(Some(Binding::new(&user("a", "one"), &pid)));
        for phase in ["saved", "resuming", "running"] {
            write_json(&registry, &json!({"phase":phase,"process":pid})).unwrap();
            let doc = page().expect("overlapping GET waited for guest readiness");
            assert_eq!(doc.status(), 200);
            assert_eq!(doc.headers()["x-bench-static"], "1");
            assert_eq!(doc.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert!(matches!(app.startup.lock().unwrap().as_ref(),
            Some(Startup::Starting(_, _, Some(pages))) if pages.issued == 3));
        *app.startup.lock().unwrap() = None;
        let get = |etag: Option<&HeaderValue>| request("/_vmnook/v/assets/1", etag);
        let first = get(None).await;
        assert_eq!(first.status(), 200);
        let tag = Some(&first.headers()[header::ETAG]);
        let cached = get(tag).await;
        assert_eq!(cached.status(), 304);
        assert!(
            server::to_bytes(cached.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        let denied = |r: Response, code: u16| {
            assert_eq!(r.status().as_u16(), code);
            assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!r.headers().contains_key(header::ETAG));
        };
        write_json(
            &registry,
            &json!({"phase":"running","process":["boot",2,"20"]}),
        )
        .unwrap();
        denied(get(tag).await, 404);
        write_json(&registry, &running).unwrap();
        meta["assignment_generation"] = json!("two");
        write_json(&metadata, &meta).unwrap();
        denied(get(tag).await, 404);
        meta["assignment_generation"] = json!("one");
        write_json(&metadata, &meta).unwrap();
        assert_eq!(get(tag).await.status(), 304);
        users["a"]["vms"][0] = json!("other");
        write_json(&store, &users).unwrap();
        denied(get(tag).await, 403);
        denied(get(tag).await, 401);
    }

    #[test]
    fn issued_resources_survive_draft_changes_and_check_the_binding() {
        let who = user("a", "one");
        let pid = serde_json::json!([11, "start"]);
        let (mut cache, asset) = draft(&pid);
        let path = "/_vmnook/v/assets/1";
        assert!(cache.asset(&who, &pid, path).is_none());
        let mut doc = cache.page(&who, &pid).unwrap();
        assert_eq!(browser_cache(&mut doc, &[asset.tag.clone()]), "no-store");
        let mut issued = cache.asset(&who, &pid, path).unwrap();
        assert_eq!(
            browser_cache(&mut issued, &[asset.tag]),
            "private, no-cache, must-revalidate"
        );
        assert_eq!(issued.status(), StatusCode::NOT_MODIFIED);
        cache.draft = None;
        assert!(cache.asset(&who, &pid, path).is_some());
        assert!(cache.asset(&user("b", "one"), &pid, path).is_none());
        assert!(cache.asset(&user("a", "two"), &pid, path).is_none());
        assert!(cache.asset(&who, &Value::Null, path).is_none());
        assert!(cache.asset(&who, &pid, "/_vmnook/v/").is_none());
        assert!(cache.asset(&who, &pid, "/_vmnook/other/assets/1").is_none());
        assert!(cache.page(&who, &pid).is_none());
    }
}
