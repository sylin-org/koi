//! 24-word recovery sheets, deterministic key derivation, founding spot-check
//! indices, and slow 4-word request verification phrases.

use std::fmt;
use std::num::NonZeroU32;

use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use rand::Rng as _;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, CryptoError, KeyPair};
use crate::link::SpacePin;

/// Number of words in a recovery sheet.
pub const WORD_COUNT: usize = 24;

/// Number of words in a slow request verification phrase.
pub const PHRASE_WORD_COUNT: usize = 4;

/// Number of words sampled during founding confirmation.
pub const SPOT_CHECK_COUNT: usize = 3;

/// PBKDF2-HMAC-SHA-256 iteration count for 4-word request verification phrases.
pub const PHRASE_PBKDF2_ROUNDS: u32 = 600_000;

/// Salt used for 4-word request verification phrases.
pub const PHRASE_SALT: &[u8] = b"koi-certmesh/phrase/v1";

/// Domain separation label for deterministic spot-check index selection.
const LABEL_SPOT_CHECK: &[u8] = b"koi-certmesh/spot-check/v1\0";

/// Errors raised when parsing or verifying recovery words or request phrases.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WordsError {
    #[error("expected {expected} recovery words, got {actual}")]
    WordCount { expected: usize, actual: usize },
    #[error("unknown recovery word at position {}: {word:?}", position + 1)]
    UnknownWord { position: usize, word: String },
    #[error("recovery word checksum mismatch")]
    ChecksumMismatch,
    #[error("invalid request hash: {0}")]
    InvalidRequestHash(String),
}

/// 256-bit recovery sheet encoded as 24 lowercase English words with an 8-bit
/// SHA-256 checksum.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySheet {
    entropy: [u8; 32],
    words: [&'static str; WORD_COUNT],
}

impl Zeroize for RecoverySheet {
    fn zeroize(&mut self) {
        self.entropy.zeroize();
        self.words.fill("");
        std::hint::black_box(&self.words);
    }
}

impl Drop for RecoverySheet {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for RecoverySheet {}

impl RecoverySheet {
    /// Generates a fresh 256-bit recovery sheet using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut entropy = [0u8; 32];
        rand::rng().fill_bytes(&mut entropy);
        Self::from_entropy(entropy)
    }

    /// Encodes 256 bits of entropy into a 24-word recovery sheet with an 8-bit
    /// SHA-256 checksum.
    pub fn from_entropy(entropy: [u8; 32]) -> Self {
        let checksum: [u8; 32] = Sha256::digest(entropy).into();
        let mut bits = Zeroizing::new([0u8; 33]);
        bits[..32].copy_from_slice(&entropy);
        bits[32] = checksum[0];

        let mut words = [""; WORD_COUNT];
        for (i, slot) in words.iter_mut().enumerate() {
            let idx = extract_11_bits(&*bits, i);
            *slot = WORDLIST[idx];
        }
        Self { entropy, words }
    }

    /// Parses 24 recovery words (ASCII case-insensitive, whitespace-separated)
    /// and verifies the embedded 8-bit SHA-256 checksum.
    pub fn parse(input: &str) -> Result<Self, WordsError> {
        let tokens = Zeroizing::new(
            input
                .split([' ', '\t', '\n', '\x0c', '\r'])
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<String>>(),
        );

        if tokens.len() != WORD_COUNT {
            return Err(WordsError::WordCount {
                expected: WORD_COUNT,
                actual: tokens.len(),
            });
        }

        let mut bits = Zeroizing::new([0u8; 33]);
        let mut words = [""; WORD_COUNT];

        for (i, token) in tokens.iter().enumerate() {
            let idx =
                WORDLIST
                    .binary_search(&token.as_str())
                    .map_err(|_| WordsError::UnknownWord {
                        position: i,
                        word: token.clone(),
                    })?;
            words[i] = WORDLIST[idx];
            write_11_bits(&mut *bits, i, idx);
        }

        let mut entropy = [0u8; 32];
        entropy.copy_from_slice(&bits[..32]);
        let expected_checksum: [u8; 32] = Sha256::digest(entropy).into();
        if bits[32] != expected_checksum[0] {
            entropy.zeroize();
            return Err(WordsError::ChecksumMismatch);
        }

        Ok(Self { entropy, words })
    }

    /// Returns the 24 recovery words.
    pub fn words(&self) -> &[&'static str; WORD_COUNT] {
        &self.words
    }

    /// Formats the 24 words as a single space-separated string.
    pub fn format_phrase(&self) -> String {
        self.words.join(" ")
    }

    /// Returns the raw 256-bit entropy.
    pub fn entropy(&self) -> &[u8; 32] {
        &self.entropy
    }

    /// Deterministically derives the ML-DSA-65 recovery key pair from this sheet.
    pub fn derive_recovery_key(&self) -> Result<KeyPair, CryptoError> {
        KeyPair::derive_recovery(&self.entropy)
    }

    /// Verifies three spot-check words entered by the operator during founding.
    pub fn verify_sample(
        &self,
        indices: &[usize; SPOT_CHECK_COUNT],
        guesses: &[&str; SPOT_CHECK_COUNT],
    ) -> bool {
        indices.iter().zip(guesses.iter()).all(|(&idx, &guess)| {
            idx < WORD_COUNT && self.words[idx].eq_ignore_ascii_case(guess.trim())
        })
    }
}

impl fmt::Debug for RecoverySheet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverySheet")
            .field("words", &"[REDACTED]")
            .finish()
    }
}

/// Returns 3 distinct deterministic word indices in `0..24` derived from `pin`
/// for the founding verification spot-check UX.
pub fn sample_check_indices(pin: &SpacePin) -> [usize; SPOT_CHECK_COUNT] {
    let digest = crypto::sha256_domain(LABEL_SPOT_CHECK, pin.0.as_bytes());
    let mut chosen = Vec::with_capacity(SPOT_CHECK_COUNT);
    let mut cursor = 0usize;

    while chosen.len() < SPOT_CHECK_COUNT {
        let byte = digest[cursor % digest.len()];
        cursor += 1;
        // Rejection-sample cleanly on 24 * 10 = 240 to avoid modulo bias.
        if byte < 240 || cursor > 64 {
            let candidate = (byte as usize) % WORD_COUNT;
            if !chosen.contains(&candidate) {
                chosen.push(candidate);
            }
        }
    }

    chosen.sort_unstable();
    [chosen[0], chosen[1], chosen[2]]
}

/// Derives a 4-word slow verification phrase from raw `request_hash` bytes using
/// PBKDF2-HMAC-SHA-256 (600,000 iterations) so operators never compare hex hashes.
pub fn request_phrase(request_hash: &[u8]) -> [&'static str; PHRASE_WORD_COUNT] {
    request_phrase_with_rounds(request_hash, PHRASE_PBKDF2_ROUNDS)
}

/// Derives a 4-word verification phrase from a 64-char hex request hash.
pub fn request_phrase_hex(
    request_hash_hex: &str,
) -> Result<[&'static str; PHRASE_WORD_COUNT], WordsError> {
    let bytes = crypto::hex_decode_32(request_hash_hex)
        .map_err(|e| WordsError::InvalidRequestHash(e.to_string()))?;
    Ok(request_phrase(&bytes))
}

fn request_phrase_with_rounds(
    request_hash: &[u8],
    rounds: u32,
) -> [&'static str; PHRASE_WORD_COUNT] {
    let iterations = NonZeroU32::new(rounds.max(1)).expect("non-zero rounds");
    let mut out = [0u8; 8];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        PHRASE_SALT,
        request_hash,
        &mut out,
    );

    let mut phrase = [""; PHRASE_WORD_COUNT];
    for (i, slot) in phrase.iter_mut().enumerate() {
        let idx = extract_11_bits(&out, i);
        *slot = WORDLIST[idx];
    }
    phrase
}

fn extract_11_bits(bytes: &[u8], word_index: usize) -> usize {
    let start_bit = word_index * 11;
    let mut acc = 0usize;
    for bit_offset in 0..11 {
        let bit_pos = start_bit + bit_offset;
        let byte = bytes[bit_pos / 8];
        let bit = (byte >> (7 - (bit_pos % 8))) & 1;
        acc = (acc << 1) | (bit as usize);
    }
    acc
}

fn write_11_bits(bytes: &mut [u8], word_index: usize, value: usize) {
    let start_bit = word_index * 11;
    for bit_offset in 0..11 {
        let bit_pos = start_bit + bit_offset;
        let bit = ((value >> (10 - bit_offset)) & 1) as u8;
        if bit == 1 {
            bytes[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
        }
    }
}

/// 2,048-word strictly sorted lowercase English wordlist (11 bits per word).
#[rustfmt::skip]
static WORDLIST: [&str; 2048] = [
    "aback", "abandon", "abbot", "ability", "abode", "abound", "abroad", "absent",
    "abuse", "access", "account", "achieve", "acquire", "act", "active", "acute",
    "add", "address", "adjust", "admit", "adore", "advance", "advice", "aerial",
    "affirm", "after", "age", "agent", "aging", "ahead", "air", "alarm",
    "alert", "align", "allay", "allied", "alloy", "almost", "aloof", "alpine",
    "altar", "always", "amber", "amid", "amount", "anchor", "and", "angle",
    "animal", "annual", "anoint", "anthem", "apart", "appeal", "apple", "appoint",
    "aqua", "arcade", "ardent", "arena", "ark", "army", "arouse", "arrive",
    "arson", "artist", "ashamed", "ask", "aspect", "assault", "assess", "assist",
    "asthma", "astute", "atom", "attack", "attend", "attic", "attract", "audit",
    "aura", "autumn", "avenge", "avert", "avow", "award", "awash", "awful",
    "awning", "axis", "babble", "baby", "badge", "bag", "bait", "baker",
    "bald", "ballet", "bamboo", "band", "bandit", "banjo", "banquet", "bar",
    "bard", "barge", "barn", "barren", "base", "basic", "basis", "bass",
    "batch", "bathe", "battle", "bay", "beach", "beagle", "beam", "beard",
    "beauty", "because", "become", "beech", "beer", "befall", "began", "begin",
    "behind", "belay", "believe", "bellow", "below", "bench", "benefit", "beret",
    "berth", "besiege", "bet", "between", "beyond", "bible", "bid", "bike",
    "billet", "bin", "bingo", "bird", "bishop", "bit", "black", "bland",
    "blast", "bleak", "bleed", "blew", "blink", "bloat", "block", "bloom",
    "blouse", "bluff", "blurt", "boar", "boat", "bode", "bogey", "bold",
    "bond", "bonnet", "book", "boot", "booty", "born", "boss", "bother",
    "bottom", "bound", "bout", "bowl", "boy", "bracket", "brain", "branch",
    "brass", "brave", "brawn", "breach", "breast", "breed", "brew", "brick",
    "bridle", "bright", "brine", "brisk", "broil", "broker", "brood", "broom",
    "brought", "browse", "brush", "brute", "bucket", "buddy", "buffalo", "bug",
    "bugle", "bulge", "bullet", "bumper", "bunch", "bunk", "buoy", "burger",
    "burlap", "burp", "burst", "bush", "bustle", "but", "butt", "buyer",
    "bygone", "cab", "cabana", "cabinet", "cache", "cadet", "cage", "calamity",
    "call", "calve", "camp", "can", "cancel", "candle", "canine", "canker",
    "canon", "canteen", "canyon", "cape", "capital", "capsule", "captive", "caramel",
    "caravan", "care", "cargo", "carol", "carport", "carry", "carton", "case",
    "casing", "cask", "caste", "cat", "cater", "catnap", "caught", "caution",
    "cavern", "cease", "cede", "cell", "cement", "cent", "century", "cereal",
    "chaff", "chalet", "champ", "change", "chaos", "chapter", "charge", "charm",
    "charter", "chaste", "cheap", "cheek", "cheer", "chef", "chess", "chick",
    "chief", "chili", "chimney", "chip", "chivalry", "choir", "choose", "chord",
    "chosen", "chubby", "chuckle", "chunk", "chute", "cinch", "cinema", "circuit",
    "cite", "city", "clack", "claim", "clamor", "clang", "claret", "clarity",
    "class", "clause", "clean", "cleave", "cleft", "clerk", "client", "climax",
    "clinch", "clink", "cloak", "clog", "closet", "cloth", "clout", "clown",
    "clue", "clumsy", "clutch", "coal", "coat", "cobalt", "cobra", "cocoa",
    "code", "coffee", "cog", "coin", "collar", "collide", "colony", "colt",
    "comb", "come", "comfort", "comma", "comment", "compact", "compass", "compile",
    "complex", "compost", "con", "concept", "concert", "condemn", "conduct", "confess",
    "confirm", "confuse", "conic", "connect", "console", "consul", "contact", "content",
    "contour", "convent", "converse", "convey", "coo", "cool", "cooper", "copy",
    "cordial", "corn", "corps", "correct", "cortex", "cost", "cot", "cotton",
    "cough", "counsel", "country", "coupon", "course", "cove", "covert", "coward",
    "cower", "cozy", "cradle", "cram", "crane", "cranny", "crater", "crayon",
    "creak", "crease", "creed", "creole", "crest", "crib", "cricket", "crimp",
    "crinkle", "critic", "crock", "crony", "cross", "crowd", "cruel", "crumb",
    "crunch", "crutch", "crypt", "cub", "cubicle", "cudgel", "cull", "culture",
    "cupboard", "curb", "cure", "curl", "currant", "curse", "curtain", "cusp",
    "cut", "cutler", "cycle", "cypress", "dad", "daffodil", "dainty", "dale",
    "damage", "damn", "dampen", "dander", "dangle", "dare", "darken", "dart",
    "date", "dawdle", "daze", "deacon", "deal", "dear", "debate", "debris",
    "debug", "decay", "decent", "deck", "decline", "decoy", "deduct", "deep",
    "deer", "default", "defend", "define", "defray", "defy", "deity", "delete",
    "delta", "delve", "demise", "demote", "denial", "dense", "dental", "depart",
    "deploy", "depot", "deputy", "derive", "deserve", "desk", "despite", "destiny",
    "detail", "deter", "deuce", "devil", "devote", "dew", "dialog", "diary",
    "dictate", "diesel", "digest", "dike", "dilemma", "dim", "din", "ding",
    "dingy", "dint", "direct", "dirty", "disc", "discern", "disdain", "dislike",
    "dismiss", "display", "dissect", "distort", "ditty", "diver", "divest", "divorce",
    "doctor", "doer", "doing", "doll", "domain", "done", "donut", "door",
    "dorsal", "dote", "dough", "dowel", "downy", "dozen", "drag", "drake",
    "drank", "drawer", "dread", "dredge", "dress", "dribble", "drink", "drivel",
    "drizzle", "drone", "drop", "drown", "drug", "dry", "dub", "dud",
    "duel", "duke", "duly", "dump", "dungeon", "dupe", "during", "dust",
    "dwarf", "dye", "dynamo", "eager", "earl", "earth", "east", "eaten",
    "ebb", "eclipse", "eddy", "edict", "edit", "eel", "effort", "eight",
    "elapse", "elate", "elect", "elevate", "elicit", "elk", "else", "embark",
    "ember", "emboss", "emerald", "emit", "empire", "empty", "enact", "enchant",
    "encode", "endear", "endure", "energy", "engine", "enhance", "enlarge", "enough",
    "enroll", "ensure", "entice", "entomb", "entreat", "envy", "epic", "equate",
    "equity", "erect", "err", "error", "escort", "essence", "etch", "ethic",
    "even", "event", "evict", "evoke", "exact", "example", "excel", "excise",
    "exclude", "exempt", "exhale", "exile", "exodus", "expect", "expert", "explain",
    "explore", "express", "extol", "extra", "exult", "eyelid", "facade", "fact",
    "factory", "fail", "fairy", "falcon", "fallow", "fame", "famous", "fang",
    "fare", "farmer", "fasten", "fate", "fatigue", "fault", "fawn", "feat",
    "fed", "feeble", "feel", "feign", "fellow", "female", "fence", "ferment",
    "ferry", "fester", "feud", "few", "fiber", "fiddle", "fiend", "fiery",
    "fifth", "fight", "filial", "filly", "filter", "final", "find", "finish",
    "fir", "first", "fission", "five", "fizz", "flag", "flak", "flank",
    "flash", "flat", "flavor", "flay", "fled", "fleece", "flesh", "flick",
    "flinch", "flip", "float", "floor", "floral", "flout", "flu", "flue",
    "fluid", "flunk", "flux", "foam", "foggy", "foliage", "folly", "font",
    "fool", "forage", "force", "foreign", "forge", "fork", "format", "forth",
    "forty", "fossil", "foul", "four", "fox", "frail", "frank", "fray",
    "free", "freight", "frenzy", "friar", "fright", "frisk", "frock", "from",
    "frost", "froze", "fruit", "fudge", "fumble", "fund", "funnel", "fur",
    "furnace", "furry", "fuse", "fussy", "future", "gab", "gaffe", "gain",
    "gala", "gall", "gallon", "game", "gander", "gap", "garb", "gargle",
    "garment", "garnet", "garter", "gasket", "gather", "gaunt", "gave", "gay",
    "gear", "gel", "gender", "generous", "gentle", "geology", "get", "ghastly",
    "giddy", "gild", "gimlet", "ginger", "girdle", "gist", "glacier", "glamour",
    "gland", "glaze", "glee", "glide", "glimpse", "glitch", "globe", "gloss",
    "glue", "glut", "gnash", "gnome", "gobble", "goblin", "golden", "gong",
    "gorge", "gosling", "gossip", "gourd", "gown", "grade", "grain", "grange",
    "grape", "grasp", "gravel", "gravy", "grease", "greedy", "grew", "grid",
    "grim", "grind", "grizzly", "groin", "groove", "ground", "grove", "grown",
    "grub", "gruff", "grunt", "guess", "guild", "guilt", "gulch", "gullet",
    "gum", "gurgle", "gusto", "guy", "gypsum", "had", "haft", "hail",
    "half", "halt", "ham", "hamper", "handy", "hanger", "happy", "harbor",
    "hardly", "harem", "harmony", "harp", "harsh", "has", "haste", "hatch",
    "hate", "haunt", "havoc", "hazard", "hazel", "heal", "hear", "hearth",
    "heave", "heavy", "heel", "heifer", "held", "helix", "helm", "hem",
    "hen", "herald", "herd", "hermit", "heron", "hex", "hiatus", "hid",
    "high", "hilt", "hinder", "hint", "his", "hit", "hoard", "hoax",
    "hock", "hog", "holder", "hollow", "holster", "home", "honest", "honor",
    "hoof", "hoot", "hopper", "hornet", "hose", "hostage", "hotel", "house",
    "how", "hub", "hue", "huge", "hum", "humble", "humor", "hundred",
    "hungry", "hurdle", "hurrah", "hurtle", "husk", "hut", "hyena", "hype",
    "icicle", "idea", "idiot", "idol", "ignore", "illness", "imbibe", "immense",
    "immune", "impale", "impeach", "impend", "imply", "impress", "impulse", "incite",
    "income", "indeed", "indian", "indoor", "infant", "infer", "infill", "inflate",
    "infuse", "inhale", "inhibit", "injure", "inlay", "inn", "inning", "inquire",
    "inside", "inspect", "instant", "instill", "intend", "inter", "intrude", "invade",
    "invert", "invoke", "irony", "issue", "item", "jab", "jacket", "jagged",
    "jail", "jangle", "jaunt", "jazz", "jeep", "jelly", "jest", "jewel",
    "jiggle", "jingle", "jockey", "joint", "jolly", "jot", "journey", "judge",
    "juggle", "jumble", "jump", "junk", "juror", "justice", "kale", "kayak",
    "keep", "ken", "kernel", "key", "kid", "kill", "kilt", "kindle",
    "king", "kipper", "kit", "kitten", "kiwi", "knead", "knelt", "knight",
    "knock", "knot", "knuckle", "label", "lack", "lad", "laden", "lag",
    "laid", "lake", "lame", "lance", "lank", "lapel", "larch", "lark",
    "lass", "latch", "later", "lathe", "latter", "launch", "lava", "law",
    "lawyer", "layer", "lazy", "leader", "league", "leap", "leash", "leave",
    "led", "leech", "leery", "legacy", "legion", "lend", "lent", "less",
    "lest", "lethal", "lever", "liar", "liberty", "lick", "lie", "light",
    "lilac", "limb", "lime", "line", "liner", "link", "lion", "liquid",
    "list", "liter", "little", "lively", "lizard", "loam", "loathe", "lobe",
    "locate", "locust", "lofty", "loin", "loll", "long", "loon", "loosen",
    "lope", "lore", "loser", "lot", "loud", "louse", "love", "lower",
    "lube", "lucky", "lug", "lumber", "lunch", "lurch", "lurid", "lust",
    "luxury", "lynx", "macaw", "machine", "made", "magnet", "maiden", "maim",
    "major", "malady", "mall", "malt", "man", "manger", "mania", "mantel",
    "manual", "map", "marble", "margin", "market", "marsh", "martyr", "mask",
    "mast", "mat", "matrix", "mature", "may", "maze", "meager", "meant",
    "medal", "median", "medium", "meet", "melt", "memory", "mental", "mentor",
    "mere", "merry", "message", "meteor", "metric", "mice", "middle", "midst",
    "mighty", "mile", "millet", "mind", "miner", "minion", "mint", "mirage",
    "mirth", "misery", "mistake", "mitten", "moan", "mob", "mode", "modest",
    "mogul", "mold", "molten", "money", "month", "moon", "moose", "moral",
    "morn", "mortal", "moss", "motel", "motif", "motor", "mount", "mouse",
    "mover", "mower", "mucus", "muff", "muffle", "mulch", "mumble", "mural",
    "murk", "muscle", "mush", "musket", "must", "muster", "mutiny", "mutual",
    "myrrh", "myself", "nag", "naked", "nape", "nasal", "nation", "naught",
    "nave", "near", "neck", "needle", "neigh", "nephew", "nestle", "nettle",
    "never", "next", "nice", "nick", "night", "ninety", "nipple", "nob",
    "nod", "noisy", "noodle", "noose", "norm", "nose", "notch", "notify",
    "noun", "novice", "nuance", "null", "nun", "nut", "nymph", "oasis",
    "obey", "oblong", "observe", "obtuse", "occur", "octave", "odd", "odor",
    "offer", "often", "oil", "oint", "olden", "omen", "one", "only",
    "onward", "opal", "opera", "oppose", "option", "orange", "orchid", "ore",
    "orient", "ornate", "other", "ounce", "out", "outer", "outlaw", "outrage",
    "oval", "over", "owl", "ox", "oyster", "pack", "pact", "paddock",
    "page", "pain", "pair", "palate", "palm", "panda", "pang", "pansy",
    "pantry", "papaya", "parade", "parch", "parent", "parlor", "parrot", "partial",
    "pass", "pasta", "pastor", "pat", "patent", "patrol", "pause", "pawn",
    "peace", "peak", "pear", "peat", "peck", "peddle", "peep", "pelican",
    "pen", "pend", "penny", "perch", "perish", "person", "pestle", "petite",
    "pew", "phase", "phobia", "photo", "piano", "picnic", "pier", "pig",
    "pike", "pill", "pilot", "pinch", "ping", "pioneer", "pique", "piston",
    "pitch", "pivot", "place", "plaid", "plan", "planet", "plaque", "plate",
    "plead", "pledge", "plight", "plow", "plug", "plume", "plunge", "plush",
    "pocket", "poet", "point", "poke", "police", "polite", "polo", "pond",
    "poodle", "pop", "porch", "pork", "porter", "post", "pot", "potion",
    "pound", "powder", "prawn", "prefer", "press", "price", "priest", "prince",
    "prism", "privacy", "probe", "process", "product", "program", "promise", "prong",
    "propel", "protect", "proud", "provide", "pry", "puck", "puff", "pulley",
    "pulse", "pumpkin", "pundit", "punk", "pup", "puppy", "purple", "pursue",
    "putty", "quack", "quaint", "quark", "quart", "quasi", "queen", "quench",
    "quest", "quiet", "quince", "quirk", "quiver", "quota", "rabble", "rack",
    "radial", "radish", "raft", "rage", "rain", "rally", "ramble", "random",
    "ransom", "rapid", "rascal", "rat", "ratio", "rave", "ray", "razor",
    "read", "realm", "rear", "rebel", "recall", "recede", "recipe", "recoil",
    "recount", "rector", "redeem", "reef", "reel", "reflect", "refund", "regal",
    "regime", "regret", "reject", "relax", "relent", "relief", "rely", "remedy",
    "remote", "render", "renown", "repeal", "repent", "repose", "request", "resent",
    "resign", "result", "retain", "retort", "reveal", "revenue", "revile", "revive",
    "reward", "ribbon", "rid", "rider", "rifle", "right", "rim", "rinse",
    "rip", "ripple", "rite", "river", "roam", "roast", "robin", "rock",
    "rode", "rodeo", "roll", "roof", "roost", "rose", "rot", "rouge",
    "rouse", "rove", "rowdy", "rubber", "rudder", "rue", "rug", "ruin",
    "rum", "rump", "runner", "runway", "rust", "rut", "sacred", "safari",
    "safety", "sage", "sailor", "salad", "sale", "sallow", "saloon", "salute",
    "sand", "sane", "sap", "sassy", "satire", "saucer", "save", "saw",
    "scald", "scam", "scan", "scarce", "scarlet", "scent", "school", "scold",
    "scorch", "scout", "scrape", "scrawl", "screw", "scroll", "sculpt", "scurry",
    "seal", "season", "secret", "secure", "sedge", "seek", "seep", "seize",
    "select", "sender", "sensor", "sepia", "serf", "sermon", "serve", "session",
    "seven", "severe", "shack", "shaft", "shale", "sham", "shank", "shark",
    "shave", "sheaf", "sheath", "sheep", "shelf", "shepherd", "shield", "shin",
    "shiny", "shirk", "shoal", "shod", "shook", "shore", "shot", "shove",
    "show", "shred", "shriek", "shrine", "shroud", "shrunk", "shuffle", "shut",
    "shy", "side", "sieve", "sight", "silent", "silky", "silo", "similar",
    "since", "singe", "sink", "sir", "sister", "six", "size", "skew",
    "skid", "skim", "skip", "skit", "sky", "slag", "slang", "slap",
    "slattern", "sled", "sleep", "sleigh", "slice", "slide", "slime", "slink",
    "slit", "slog", "slop", "slot", "slow", "slum", "slur", "sly",
    "smart", "smear", "smile", "smith", "smoke", "smudge", "snack", "snake",
    "snarl", "sneer", "sniff", "snob", "snout", "snuff", "soak", "soar",
    "soccer", "socket", "sofa", "soften", "solar", "sole", "solo", "some",
    "sonar", "soon", "sop", "sort", "sound", "source", "space", "spank",
    "spark", "spasm", "speak", "speck", "speed", "spend", "spice", "spigot",
    "spin", "spiral", "spirit", "splash", "spoil", "sponsor", "spool", "sport",
    "sprain", "spray", "sprig", "sprint", "spruce", "spun", "spurn", "spy",
    "squall", "squat", "squeal", "squint", "squirm", "stable", "stag", "stain",
    "stake", "stall", "stand", "star", "stark", "start", "state", "stave",
    "steak", "steam", "steep", "stench", "stern", "stiff", "still", "stink",
    "stitch", "stoke", "stolen", "stony", "stoop", "stork", "stout", "stow",
    "strand", "straw", "stream", "stress", "stride", "string", "strive", "stroke",
    "strong", "strung", "stuck", "study", "stump", "stunk", "sturdy", "subdue",
    "suburb", "such", "suds", "sugar", "suitor", "sullen", "sum", "summon",
    "sung", "sunny", "super", "supply", "surge", "survey", "swab", "swallow",
    "swan", "swath", "sweat", "sweet", "swerve", "swim", "swipe", "swish",
    "swivel", "sword", "swung", "syntax", "system", "table", "tack", "tactic",
    "tail", "take", "talent", "tallow", "tame", "tan", "tango", "tap",
    "tapir", "tardy", "tarnish", "tart", "taste", "tattle", "taught", "tavern",
    "taxi", "teak", "team", "tedious", "teeth", "temper", "tempt", "tenant",
    "tendon", "tenor", "tenth", "tepid", "terrain", "terse", "text", "thaw",
    "theater", "them", "there", "they", "thief", "thin", "third", "this",
    "those", "thought", "three", "thrice", "thrive", "throb", "throw", "thrust",
    "thumb", "thus", "thyme", "tick", "tidal", "tie", "tiger", "till",
    "time", "tinge", "tinkle", "tint", "tiptoe", "titan", "toast", "today",
    "toffee", "toil", "told", "tomb", "ton", "tongs", "too", "toot",
    "top", "topple", "torment", "torrent", "torture", "tot", "totter", "tour",
    "toward", "tower", "toy", "tract", "tragic", "trait", "tramp", "trap",
    "travel", "treat", "tree", "tremor", "trestle", "trick", "trifle", "trim",
    "trip", "trite", "troll", "troop", "trot", "troupe", "truant", "trudge",
    "truffle", "trumpet", "truth", "tuba", "tuck", "tulip", "tumor", "tunic",
    "turbine", "turkey", "turnip", "tusk", "tuxedo", "tweak", "twelve", "twig",
    "twine", "twirl", "twitch", "type", "ugly", "umber", "umpire", "under",
    "uneasy", "unfold", "unique", "unite", "unkind", "unload", "unreal", "unseen",
    "unto", "unused", "unwise", "upend", "uphold", "upon", "uproar", "upshot",
    "uptown", "urchin", "urn", "useful", "usurp", "utility", "vacate", "vain",
    "valid", "valor", "vamp", "vane", "vapor", "vary", "vast", "vaunt",
    "veer", "vein", "venal", "veneer", "venture", "verbal", "verify", "verse",
    "very", "vet", "via", "vibe", "victim", "view", "viking", "village",
    "vine", "viola", "viper", "virile", "virus", "vision", "vista", "vivid",
    "vodka", "voice", "volley", "vomit", "vow", "voyage", "wad", "wafer",
    "wag", "wagon", "wail", "waive", "walk", "wallop", "walnut", "wand",
    "want", "warden", "warmth", "warp", "warrior", "wash", "watch", "wattle",
    "wax", "waylay", "wealth", "wear", "weasel", "web", "wee", "weep",
    "weight", "weld", "welt", "were", "whale", "what", "whelk", "where",
    "whiff", "whim", "whine", "whir", "whisker", "whistle", "whittle", "whoop",
    "why", "wicker", "wide", "width", "wig", "wile", "wilt", "wimp",
    "winch", "windy", "wink", "winnow", "wire", "wise", "wistful", "with",
    "within", "witty", "woe", "wolf", "womb", "wont", "wooden", "wool",
    "word", "wore", "worm", "worse", "worth", "wound", "wow", "wrangle",
    "wreak", "wren", "wrest", "wriggle", "wrist", "writer", "wrong", "wrung",
    "yak", "yap", "yawn", "yearn", "yellow", "yet", "yodel", "yoke",
    "yonder", "your", "yucca", "zealot", "zenith", "zigzag", "zip", "zone",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn wordlist_is_2048_unique_sorted_lowercase_words() {
        assert_eq!(WORDLIST.len(), 2048);
        let mut seen = HashSet::with_capacity(2048);
        for (i, w) in WORDLIST.iter().enumerate() {
            assert!(!w.is_empty(), "empty word at {i}");
            assert!(
                w.bytes().all(|b| b.is_ascii_lowercase()),
                "non-lowercase ASCII word at {i}: {w}"
            );
            assert!(seen.insert(*w), "duplicate word at {i}: {w}");
            if i > 0 {
                assert!(
                    WORDLIST[i - 1] < *w,
                    "wordlist not strictly sorted at {i}: {} >= {w}",
                    WORDLIST[i - 1]
                );
            }
        }
    }

    #[test]
    fn recovery_sheet_round_trip_and_checksum() {
        let sheet = RecoverySheet::generate();
        let formatted = sheet.format_phrase();
        let parsed = RecoverySheet::parse(&formatted.to_uppercase()).expect("parse uppercase");
        assert_eq!(parsed.entropy(), sheet.entropy());
        assert_eq!(parsed.words(), sheet.words());

        // Deterministically derives same ML-DSA-65 key.
        let k1 = sheet.derive_recovery_key().expect("derive 1");
        let k2 = parsed.derive_recovery_key().expect("derive 2");
        assert_eq!(k1.key_id(), k2.key_id());
        assert_eq!(k1.public_key(), k2.public_key());

        // Spot-check helper returns 3 distinct sorted indices in 0..24.
        let pin = SpacePin(crypto::hex_encode(&[0x55u8; 32]));
        let indices = sample_check_indices(&pin);
        assert_eq!(indices.len(), 3);
        assert!(indices[0] < indices[1] && indices[1] < indices[2] && indices[2] < 24);
        assert!(sheet.verify_sample(
            &indices,
            &[
                sheet.words()[indices[0]],
                sheet.words()[indices[1]],
                sheet.words()[indices[2]],
            ]
        ));
    }

    #[test]
    fn recovery_sheet_rejects_bad_count_unknown_word_and_bad_checksum() {
        assert!(matches!(
            RecoverySheet::parse("aback abacus"),
            Err(WordsError::WordCount {
                expected: 24,
                actual: 2
            })
        ));

        let sheet = RecoverySheet::from_entropy([0x11u8; 32]);
        let mut words: Vec<&str> = sheet.words().to_vec();
        words[0] = "notarealword";
        assert!(matches!(
            RecoverySheet::parse(&words.join(" ")),
            Err(WordsError::UnknownWord { position: 0, .. })
        ));

        // Flip word 0 to a different valid word to break checksum.
        let mut bad_words: Vec<&str> = sheet.words().to_vec();
        bad_words[0] = if bad_words[0] == "aback" {
            "abacus"
        } else {
            "aback"
        };
        assert_eq!(
            RecoverySheet::parse(&bad_words.join(" ")),
            Err(WordsError::ChecksumMismatch)
        );
    }

    #[test]
    fn request_phrase_is_deterministic_four_words() {
        let h1 = [0x33u8; 32];
        let h2 = [0x34u8; 32];
        let p1 = request_phrase(&h1);
        let p1_again = request_phrase(&h1);
        let p2 = request_phrase(&h2);
        assert_eq!(p1, p1_again);
        assert_ne!(p1, p2);
        for w in p1 {
            assert!(WORDLIST.binary_search(&w).is_ok());
        }
    }
}

#[test]
fn zeroizing_a_sheet_also_forgets_the_word_order() {
    let mut sheet = RecoverySheet::from_entropy([42; 32]);
    sheet.zeroize();
    assert_eq!(sheet.entropy(), &[0; 32]);
    assert!(sheet.words().iter().all(|s| s.is_empty()));
}
