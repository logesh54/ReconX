"""ReconX - local domain & IP intelligence reconnaissance platform.

Only lightweight metadata lives here. The CLI launcher imports this package
with the *system* Python (no third-party deps), so nothing heavy may be
imported at package import time.
"""

__version__ = "0.3.0"
APP_NAME = "reconx"
PHASE = 3
