"""Product name and tagline: the one place in the backend (frontend: frontend/src/brand.ts).

Technical names stay as they are, so existing installations keep working: the Python package and
CLI ``dmarc``, the ``DMARC_`` environment prefix, the database and Compose project name ``dmarc``,
the app role values and the key-derivation labels in secrets_store.py.
"""

PRODUCT_NAME = "Signet"
TAGLINE = "DMARC monitoring & enforcement"
FULL_NAME = f"{PRODUCT_NAME} – {TAGLINE}"
BRAND_COLOR = "#a8231c"  # wax red, logo and brand moments only
