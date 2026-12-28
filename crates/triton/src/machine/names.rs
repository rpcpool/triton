//! Generated machine names: a noun, a verb and a number, such as `otter-jumps-42`.

#[rustfmt::skip]
const NOUNS: [&str; 64] = [
    "acorn", "badger", "bison", "brook", "cactus", "canary", "cedar", "cloud",
    "coral", "cricket", "deer", "dolphin", "duck", "eagle", "ember", "fern",
    "finch", "forest", "frog", "garden", "gecko", "goose", "harbor", "heron",
    "hill", "island", "kettle", "koala", "lake", "lantern", "lemon", "lemur",
    "lilac", "lobster", "maple", "marble", "meadow", "melon", "moose", "moth",
    "otter", "owl", "panda", "parrot", "pebble", "pelican", "penguin", "pepper",
    "pine", "pony", "puffin", "quail", "rabbit", "raven", "river", "salmon",
    "seal", "sparrow", "thistle", "tiger", "tulip", "turtle", "walrus", "willow",
];

#[rustfmt::skip]
const VERBS: [&str; 64] = [
    "arrives", "beams", "bounces", "builds", "camps", "chats", "cheers", "claps",
    "climbs", "dances", "dashes", "dives", "draws", "dreams", "drifts", "drums",
    "explores", "floats", "flies", "gathers", "giggles", "glides", "glows", "greets",
    "grins", "hikes", "hops", "hums", "jogs", "juggles", "jumps", "knits",
    "laughs", "leaps", "learns", "listens", "marches", "naps", "paddles", "paints",
    "plays", "reads", "rests", "roams", "rolls", "rows", "runs", "sails",
    "shines", "sings", "skates", "skips", "smiles", "spins", "strolls", "swims",
    "travels", "twirls", "waits", "walks", "wanders", "waves", "whistles", "writes",
];

/// A random name. The number is from 10 to 99.
pub fn generate() -> anyhow::Result<String> {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("os random source: {e}"))?;
    let noun = NOUNS[usize::from(b[0]) % NOUNS.len()];
    let verb = VERBS[usize::from(b[1]) % VERBS.len()];
    let number = 10 + u16::from_le_bytes([b[2], b[3]]) % 90;
    Ok(format!("{noun}-{verb}-{number}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::api::parse_name;

    #[test]
    fn every_combination_is_a_distinct_valid_name() {
        let mut all = std::collections::HashSet::new();
        for noun in NOUNS {
            for verb in VERBS {
                for number in 10..=99 {
                    let name = format!("{noun}-{verb}-{number}");
                    assert_eq!(parse_name(&name).as_ref(), Ok(&name));
                    all.insert(name);
                }
            }
        }
        assert_eq!(all.len(), 64 * 64 * 90);
        for _ in 0..1000 {
            let name = generate().unwrap();
            assert!(all.contains(&name), "{name}");
        }
    }
}
