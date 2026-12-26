const ROUTING_PRESETS: &str = include_str!("../../data/routing-presets.txt");

pub(crate) struct RoutingPreset {
    pub name: &'static str,
    pub domains: Vec<&'static str>,
}

pub(crate) fn routing_presets() -> Vec<RoutingPreset> {
    let mut presets = Vec::<RoutingPreset>::new();
    for line in ROUTING_PRESETS.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'))
        {
            presets.push(RoutingPreset {
                name,
                domains: Vec::new(),
            });
        } else {
            presets
                .last_mut()
                .expect("routing preset domains must follow a section header")
                .domains
                .push(line);
        }
    }
    presets
}
