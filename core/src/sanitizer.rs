/// Result of stripping tracking parameters from a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeResult {
    pub url: String,
    pub stripped_count: usize,
}

const EXACT_TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "yclid",
    "dclid",
    "twclid",
    "ttclid",
    "gbraid",
    "wbraid",
    "_gl",
    "_ga",
    "fb_action_ids",
    "fb_action_types",
    "fb_ref",
];

fn is_tracking_param(key_raw: &str) -> bool {
    let key = key_raw.trim().to_ascii_lowercase();
    key.starts_with("utm_") || EXACT_TRACKING_PARAMS.contains(&key.as_str())
}

/// Strips known ad/analytics tracking query parameters while preserving path, valid params, and fragment.
pub fn sanitize_url(raw_url: &str) -> SanitizeResult {
    let (without_frag, fragment) = match raw_url.split_once('#') {
        Some((base, frag)) => (base, Some(frag)),
        None => (raw_url, None),
    };

    let Some((base, query)) = without_frag.split_once('?') else {
        return SanitizeResult {
            url: raw_url.to_string(),
            stripped_count: 0,
        };
    };

    let mut kept: Vec<&str> = Vec::new();
    let mut stripped_count = 0usize;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if is_tracking_param(key) {
            stripped_count += 1;
        } else {
            kept.push(pair);
        }
    }

    if stripped_count == 0 {
        return SanitizeResult {
            url: raw_url.to_string(),
            stripped_count: 0,
        };
    }

    let mut out = String::with_capacity(raw_url.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }

    SanitizeResult {
        url: out,
        stripped_count,
    }
}

/// Convenience helper returning only the cleaned URL string.
pub fn sanitize_url_string(raw_url: &str) -> String {
    sanitize_url(raw_url).url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_named_tracking_params_and_preserves_legitimate_query() {
        let input = "https://shop.example.com/item?id=42&utm_source=news&utm_medium=email&fbclid=abc&gclid=xyz&msclkid=123&mc_cid=99&igshid=77&sort=asc#reviews";
        let res = sanitize_url(input);
        assert_eq!(res.stripped_count, 7);
        assert_eq!(
            res.url,
            "https://shop.example.com/item?id=42&sort=asc#reviews"
        );
    }

    #[test]
    fn removes_trailing_question_mark_when_all_params_stripped() {
        let res = sanitize_url("https://example.com/article?UTM_CAMPAIGN=spring&fbclid=xyz#top");
        assert_eq!(res.stripped_count, 2);
        assert_eq!(res.url, "https://example.com/article#top");
    }

    #[test]
    fn leaves_clean_urls_untouched() {
        let clean = "https://example.com/search?q=rust+privacy&page=2";
        let res = sanitize_url(clean);
        assert_eq!(res.stripped_count, 0);
        assert_eq!(res.url, clean);
    }
}
