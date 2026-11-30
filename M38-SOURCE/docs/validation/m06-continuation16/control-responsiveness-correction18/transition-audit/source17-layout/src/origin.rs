//! Browser-origin enforcement shared by the lab server and appliance frontend.
//!
//! HTTP/2 carries `:authority` in the request URI; an ordinary Host field is
//! optional. Neither forwarded headers nor the appliance's internal listen port
//! establish the browser's origin (a TCP port forward can legitimately change
//! that port). The listener supplies the actual transport scheme.
use axum::{extract::Request, http::HeaderMap};
use reqwest::Url;

fn single_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(());
    }
    value.map(|v| v.to_str().map_err(|_| ())).transpose()
}

fn origin_url(scheme: &str, authority: &str) -> Option<Url> {
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || authority.len() > 1024
        || !authority.is_ascii()
        || authority.ends_with(':')
        || authority.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b',' | b'%')
        })
    {
        return None;
    }
    // Reject non-authority syntax before URL parsing, which otherwise repairs
    // some malformed inputs. URL normalization handles domain case, IPv6 and
    // explicit default ports without resolving DNS or stripping trailing dots.
    authority.parse::<axum::http::uri::Authority>().ok()?;
    let url = Url::parse(&format!("{scheme}://{authority}")).ok()?;
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url)
}

fn parse_origin(value: &str) -> Option<Url> {
    let (scheme, authority) = value.split_once("://")?;
    origin_url(scheme, authority)
}

pub(crate) fn same_origin(request: &Request, https: bool) -> bool {
    let scheme = if https { "https" } else { "http" };
    let Ok(site) = single_header(request.headers(), "sec-fetch-site") else {
        return false;
    };
    if site.is_some_and(|v| !matches!(v, "same-origin" | "none")) {
        return false;
    }
    let Ok(host) = single_header(request.headers(), "host") else {
        return false;
    };
    let Ok(origin) = single_header(request.headers(), "origin") else {
        return false;
    };
    if request
        .uri()
        .scheme_str()
        .is_some_and(|v| v != scheme || request.uri().authority().is_none())
    {
        return false;
    }
    let uri_target = match request.uri().authority() {
        Some(authority) => match origin_url(scheme, authority.as_str()) {
            Some(value) => Some(value),
            None => return false,
        },
        None => None,
    };
    let host_target = match host {
        Some(authority) => match origin_url(scheme, authority) {
            Some(value) => Some(value),
            None => return false,
        },
        None => None,
    };
    if let (Some(uri), Some(host)) = (&uri_target, &host_target) {
        if uri.origin() != host.origin() {
            return false;
        }
    }
    let target = uri_target.or(host_target);
    match origin {
        Some(origin) => match (parse_origin(origin), target) {
            (Some(origin), Some(target)) => origin.origin() == target.origin(),
            _ => false,
        },
        // Authenticated typed IPC and CLI requests do not have browser-origin
        // metadata. Their independent credential checks still apply. A request
        // claiming browser metadata must at least identify its target.
        None => site.is_none() || target.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request as HttpRequest, Version},
    };

    fn request(uri: &str, host: Option<&str>, origin: Option<&str>) -> Request {
        let mut r = HttpRequest::builder().uri(uri).version(Version::HTTP_2);
        if let Some(host) = host {
            r = r.header("host", host);
        }
        if let Some(origin) = origin {
            r = r.header("origin", origin);
        }
        r.body(Body::empty()).unwrap()
    }

    #[test]
    fn http2_authority_is_sufficient_without_host() {
        let r = request(
            "https://aegis.local:8443/api/auth/login",
            None,
            Some("https://aegis.local:8443"),
        );
        assert!(same_origin(&r, true));
        assert!(!same_origin(&r, false));
    }

    #[test]
    fn host_authority_default_ports_case_and_ipv6_are_normalized() {
        for (uri, host, origin, https) in [
            (
                "/api/status",
                "AEGIS.local:443",
                "https://aegis.local",
                true,
            ),
            (
                "http://aegis.local/api/status",
                "AEGIS.local:80",
                "http://aegis.local",
                false,
            ),
            (
                "https://[0:0:0:0:0:0:0:1]:443/api/status",
                "[::1]",
                "https://[::1]",
                true,
            ),
            (
                "https://127.0.0.1:18443/api/status",
                "127.0.0.1:18443",
                "https://127.0.0.1:18443",
                true,
            ),
        ] {
            assert!(
                same_origin(&request(uri, Some(host), Some(origin)), https),
                "{uri}"
            );
        }
    }

    #[test]
    fn different_origins_and_conflicting_authorities_are_denied() {
        for origin in [
            "http://aegis.local:8443",
            "https://aegis.local:8444",
            "https://other.local:8443",
            "https://aegis.local.:8443",
        ] {
            assert!(
                !same_origin(
                    &request("https://aegis.local:8443/api/status", None, Some(origin)),
                    true
                ),
                "{origin}"
            );
        }
        assert!(!same_origin(
            &request(
                "https://aegis.local:8443/api/status",
                Some("other.local:8443"),
                Some("https://other.local:8443")
            ),
            true
        ));
        assert!(!same_origin(
            &request(
                "https://aegis.local:8443/api/status",
                Some("aegis.local:8444"),
                None
            ),
            true
        ));
        assert!(!same_origin(
            &request(
                "http://aegis.local:8443/api/status",
                None,
                Some("https://aegis.local:8443")
            ),
            true
        ));
    }

    #[test]
    fn malformed_origins_are_not_repaired_into_trusted_origins() {
        for origin in [
            "null",
            "",
            "https://aegis.local:8443/",
            "https://aegis.local:8443/path",
            "https://aegis.local:8443?x=1",
            "https://aegis.local:8443#x",
            "https://user@aegis.local:8443",
            "https://aegis.local:8443 https://other.local",
            "https://aegis.local:8443,https://other.local",
            "https://aegis.local:8443\\",
            "https://%61egis.local:8443",
            "https://aegis.local:",
            "https://aegis.local:65536",
            " https://aegis.local:8443",
            "https://aegis.local:8443 ",
        ] {
            assert!(
                !same_origin(
                    &request("/api/status", Some("aegis.local:8443"), Some(origin)),
                    true
                ),
                "{origin}"
            );
        }
    }

    #[test]
    fn duplicates_and_cross_site_metadata_cannot_bypass_origin_checks() {
        for header in ["host", "origin", "sec-fetch-site"] {
            let mut r = request(
                "/api/status",
                Some("aegis.local:8443"),
                Some("https://aegis.local:8443"),
            );
            r.headers_mut()
                .insert("sec-fetch-site", "same-origin".parse().unwrap());
            let value = r.headers().get(header).unwrap().clone();
            r.headers_mut().append(header, value);
            assert!(!same_origin(&r, true), "{header}");
        }
        for site in [
            "cross-site",
            "same-site",
            "same-origin, cross-site",
            "unknown",
            "",
        ] {
            let mut r = request(
                "/api/status",
                Some("aegis.local:8443"),
                Some("https://aegis.local:8443"),
            );
            r.headers_mut()
                .insert("sec-fetch-site", site.parse().unwrap());
            assert!(!same_origin(&r, true), "{site}");
            r.headers_mut().remove("origin");
            assert!(!same_origin(&r, true), "without Origin: {site}");
        }
        for site in ["same-origin", "none"] {
            let mut r = request(
                "/api/status",
                Some("aegis.local:8443"),
                Some("https://other.local:8443"),
            );
            r.headers_mut()
                .insert("sec-fetch-site", site.parse().unwrap());
            assert!(!same_origin(&r, true));
        }
    }

    #[test]
    fn internal_requests_remain_valid_without_browser_metadata() {
        assert!(same_origin(&request("/api/status", None, None), true));
        assert!(same_origin(
            &request("/api/status", Some("localhost:8088"), None),
            false
        ));
        assert!(!same_origin(
            &request("/api/status", None, Some("https://aegis.local")),
            true
        ));
        for host in [
            "",
            "aegis.local:",
            "user@aegis.local",
            "aegis.local/path",
            "aegis.local,other.local",
        ] {
            assert!(
                !same_origin(&request("/api/status", Some(host), None), true),
                "{host}"
            );
        }
    }

    #[test]
    fn proxy_headers_cannot_replace_authority_or_transport() {
        let mut r = request(
            "https://aegis.local:8443/api/status",
            None,
            Some("https://other.local:8443"),
        );
        r.headers_mut().insert(
            "forwarded",
            "host=other.local:8443;proto=https".parse().unwrap(),
        );
        r.headers_mut()
            .insert("x-forwarded-host", "other.local:8443".parse().unwrap());
        r.headers_mut()
            .insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!same_origin(&r, true));
        r.headers_mut()
            .insert("origin", "https://aegis.local:8443".parse().unwrap());
        assert!(same_origin(&r, true));
        assert!(!same_origin(&r, false));
    }
}
