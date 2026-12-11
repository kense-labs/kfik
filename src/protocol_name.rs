//! Read protocol names written before the kfik rename.

pub(crate) fn matches(value: Option<&str>, name: &str) -> bool {
    value == Some(name)
        || value
            .and_then(legacy_suffix)
            .is_some_and(|suffix| name.strip_prefix("kfik") == Some(suffix))
}

pub(crate) fn is_legacy(value: Option<&str>) -> bool {
    value.and_then(legacy_suffix).is_some()
}

fn legacy_suffix(value: &str) -> Option<&str> {
    value.strip_prefix("kgateway")
}
