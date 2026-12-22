use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA256, digest};

const CSS: &str = include_str!("form.css");
const CREDENTIALS: &str = r#"
<label>Username
  <input name="username" autocomplete="username" maxlength="64" autocapitalize="none" spellcheck="false" required>
  <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4.5 21a7.5 6 0 0 1 15 0"/></svg>
</label>
<label>Password
  <input name="password" type="password" autocomplete="current-password" required>
  <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M7 10V7a5 5 0 0 1 10 0v3m-5 5v2"/></svg>
</label>"#;

pub(super) enum AccountPage<'a> {
    Portal(&'a str),
    Workspaces {
        host: &'a str,
        user: &'a str,
        choices: &'a str,
    },
    Login(&'a str),
    Logout,
}

impl AccountPage<'_> {
    pub(super) fn render(&self, status: StatusCode) -> Response {
        let (subtitle, choices, credentials, action, button) = match self {
            Self::Portal(_) => (
                "Sign in to your workspace",
                "",
                CREDENTIALS,
                "/login",
                "Sign in",
            ),
            Self::Workspaces { choices, .. } => {
                ("Choose a workspace", *choices, "", "/logout", "Sign out")
            }
            Self::Login(_) => ("Sign in to Harness", "", CREDENTIALS, "/login", "Sign in"),
            Self::Logout => ("Sign out of Harness?", "", "", "/logout", "Sign out"),
        };
        let (heading, title) = match self {
            Self::Workspaces { user, .. } => (
                super::portal::escape_html(user),
                format!("{subtitle} · VMNook"),
            ),
            Self::Login(name) if crate::inspect::vm_name(name) => (
                format!("VMNook · {name}"),
                format!("{name} · {subtitle} · VMNook"),
            ),
            _ => ("VMNook".to_owned(), format!("{subtitle} · VMNook")),
        };
        let alert = match (self, status) {
            (_, StatusCode::OK) => "",
            (_, StatusCode::SERVICE_UNAVAILABLE) => {
                r#"<p role="alert">Sign-in is temporarily unavailable. Try again shortly.</p>"#
            }
            _ => r#"<p role="alert">Sign-in refused. Check your username and password.</p>"#,
        };
        let logo = STANDARD.encode(include_bytes!("logo.svg"));
        // Only the shared portal serves shortcut icons and redirects sign-in across ports.
        let (icons, sources, target) = match self {
            Self::Portal(host) | Self::Workspaces { host, .. } => (
                format!(
                    r#"<link rel="icon" type="image/png" sizes="192x192" href="{icon}">
  <link rel="apple-touch-icon" sizes="192x192" href="{icon}">
  <link rel="manifest" href="/vmnook.webmanifest">"#,
                    icon = super::portal::TOUCH_ICON_URL.as_str(),
                ),
                "img-src data: 'self'; manifest-src 'self'",
                format!("https://{host}:*"),
            ),
            _ => (
                format!(r#"<link rel="icon" href="data:image/svg+xml;base64,{logo}">"#),
                "img-src data:",
                "'self'".to_owned(),
            ),
        };
        let html = format!(
            include_str!("form.html"),
            css = CSS,
            icons = icons,
            logo = logo,
            heading = heading,
            title = title,
            subtitle = subtitle,
            alert = alert,
            action = action,
            choices = choices,
            credentials = credentials,
            button = button,
        );

        let hash = STANDARD.encode(digest(&SHA256, CSS.as_bytes()));
        let policy = format!(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action {target}; \
             {sources}; style-src 'sha256-{hash}'"
        );
        let mut reply = (status, Html(html)).into_response();
        reply.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&policy).expect("validated hostname"),
        );
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn forms_keep_their_fields_and_redirect_scopes() {
        for (page, action, fields, scope) in [
            (
                AccountPage::Portal("host.test"),
                "/login",
                2,
                "https://host.test:*",
            ),
            (AccountPage::Login("demo-3"), "/login", 2, "'self'"),
            (AccountPage::Logout, "/logout", 0, "'self'"),
        ] {
            let reply = page.render(StatusCode::OK);
            let policy = reply.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(policy.contains(&format!("form-action {scope};")));
            assert!(policy.contains("default-src 'none'"));
            assert!(!policy.contains("unsafe-inline"));

            let body = to_bytes(reply.into_body(), 16 * 1024).await.unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            if matches!(page, AccountPage::Login(_)) {
                assert!(html.contains("<h1>VMNook · demo-3</h1>"));
                assert!(html.contains("<title>demo-3 · Sign in to Harness · VMNook</title>"));
            } else {
                assert!(html.contains("<h1>VMNook</h1>"));
            }
            assert!(html.contains(&format!(r#"<form method="post" action="{action}">"#)));
            assert_eq!(html.matches("<input ").count(), fields);
            assert!(!html.contains(r#"name="vm""#));
            assert_eq!(html.contains(r#"name="username""#), fields > 0);
            assert_eq!(
                html.contains(r#"name="password" type="password""#),
                fields > 0
            );
            assert!(!html.contains("<script"));
        }
    }
}
