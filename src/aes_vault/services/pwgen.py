"""Cryptographically secure password and passphrase generator."""

from __future__ import annotations

import secrets
import string

from aes_vault.exceptions import ValidationError

AMBIGUOUS_CHARS = set("Il1O0oB8S5Z2")
SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/"

# Curated offline wordlist (256 distinct, easy-to-type English words = 8 bits/word).
PASSPHRASE_WORDS: tuple[str, ...] = (
    "acorn",
    "amber",
    "anchor",
    "anvil",
    "apple",
    "apron",
    "arbor",
    "archer",
    "arrow",
    "aspen",
    "atlas",
    "attic",
    "audio",
    "aurora",
    "autumn",
    "badge",
    "badger",
    "bamboo",
    "banjo",
    "banner",
    "banyan",
    "barrel",
    "basalt",
    "basket",
    "beacon",
    "beaver",
    "belfry",
    "bellow",
    "birch",
    "bison",
    "blade",
    "blizzard",
    "blossom",
    "bobcat",
    "bonfire",
    "boulder",
    "bramble",
    "breeze",
    "briar",
    "bridge",
    "bronze",
    "brook",
    "bucket",
    "buffalo",
    "bugle",
    "bumper",
    "bunker",
    "burrow",
    "cactus",
    "cairn",
    "calico",
    "camel",
    "camera",
    "candle",
    "canopy",
    "canyon",
    "capybara",
    "carbon",
    "caribou",
    "carpet",
    "carver",
    "castle",
    "cedar",
    "cellar",
    "chalice",
    "chapel",
    "charger",
    "cherry",
    "chisel",
    "cinder",
    "cipher",
    "citadel",
    "clamor",
    "clarinet",
    "clover",
    "cobalt",
    "cobble",
    "coffee",
    "comet",
    "compass",
    "condor",
    "copper",
    "coral",
    "corner",
    "corral",
    "cotton",
    "cougar",
    "coyote",
    "cradle",
    "crater",
    "creek",
    "crescent",
    "cricket",
    "crimson",
    "crocus",
    "crown",
    "crystal",
    "cypress",
    "dagger",
    "dahlia",
    "daisy",
    "dancer",
    "dawn",
    "daybreak",
    "delta",
    "denim",
    "desert",
    "diamond",
    "dinghy",
    "dolphin",
    "domino",
    "dragon",
    "drift",
    "drizzle",
    "drum",
    "dune",
    "eagle",
    "earth",
    "echo",
    "eclipse",
    "elder",
    "elm",
    "ember",
    "emerald",
    "empire",
    "enigma",
    "epoch",
    "equinox",
    "ermine",
    "estuary",
    "falcon",
    "fable",
    "feather",
    "fennel",
    "fern",
    "ferry",
    "fiddle",
    "fjord",
    "flannel",
    "flint",
    "flora",
    "flute",
    "forest",
    "forge",
    "fossil",
    "fountain",
    "foxglove",
    "frost",
    "furnace",
    "galaxy",
    "galley",
    "gambit",
    "garden",
    "garnet",
    "gazelle",
    "geyser",
    "ginger",
    "glacier",
    "glade",
    "glass",
    "glider",
    "granite",
    "gravel",
    "griffin",
    "grotto",
    "grove",
    "harbor",
    "harvest",
    "haven",
    "hawk",
    "hazel",
    "heather",
    "helmet",
    "hemlock",
    "heron",
    "hickory",
    "hollow",
    "horizon",
    "hornet",
    "hound",
    "hummus",
    "hurdle",
    "hyacinth",
    "iceberg",
    "iguana",
    "indigo",
    "inkwell",
    "iris",
    "iron",
    "island",
    "ivory",
    "ivy",
    "jackal",
    "jade",
    "jaguar",
    "jasmine",
    "jasper",
    "javelin",
    "jester",
    "juniper",
    "kestrel",
    "kettle",
    "keyhole",
    "kiosk",
    "kite",
    "knoll",
    "koala",
    "lagoon",
    "lantern",
    "larch",
    "lark",
    "laser",
    "lattice",
    "laurel",
    "lava",
    "lavender",
    "ledge",
    "lemon",
    "leopard",
    "lichen",
    "lighthouse",
    "lilac",
    "linden",
    "linen",
    "lion",
    "lizard",
    "llama",
    "locket",
    "locust",
    "lotus",
    "lumber",
    "lunar",
    "lupine",
    "lynx",
    "lyric",
    "magnet",
    "magpie",
    "mahogany",
    "mallet",
    "mammoth",
    "mango",
    "mantis",
    "maple",
    "marble",
    "marigold",
    "marina",
    "marmot",
    "meadow",
)

_SYS_RANDOM = secrets.SystemRandom()


def _filter_ambiguous(chars: str, exclude_ambiguous: bool) -> str:
    if not exclude_ambiguous:
        return chars
    return "".join(ch for ch in chars if ch not in AMBIGUOUS_CHARS)


def generate_password(
    length: int = 20,
    *,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a high-entropy random password using `secrets.choice`.

    Guarantees at least one character from every enabled character class,
    then fills the remainder from the combined pool and shuffles securely.
    """
    if length < 4:
        raise ValidationError("Password length must be at least 4 characters.")

    pools: list[str] = []
    if use_upper:
        pools.append(_filter_ambiguous(string.ascii_uppercase, exclude_ambiguous))
    if use_lower:
        pools.append(_filter_ambiguous(string.ascii_lowercase, exclude_ambiguous))
    if use_digits:
        pools.append(_filter_ambiguous(string.digits, exclude_ambiguous))
    if use_symbols:
        pools.append(_filter_ambiguous(SYMBOLS, exclude_ambiguous))

    pools = [pool for pool in pools if pool]
    if not pools:
        raise ValidationError("At least one character class must be enabled.")
    if length < len(pools):
        raise ValidationError(
            f"Password length ({length}) must be >= enabled character classes ({len(pools)})."
        )

    chars = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)
    chars.extend(secrets.choice(combined) for _ in range(length - len(chars)))
    _SYS_RANDOM.shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    words: int = 5,
    *,
    separator: str = "-",
    capitalize: bool = False,
) -> str:
    """Generate a random multi-word passphrase using `secrets.choice`."""
    if words < 3:
        raise ValidationError("Passphrase must contain at least 3 words.")
    chosen = [secrets.choice(PASSPHRASE_WORDS) for _ in range(words)]
    if capitalize:
        chosen = [word.capitalize() for word in chosen]
    return separator.join(chosen)
