"""
Deployment coordinates for the experiment runners.

The payloads and ablation cases are expressed relative to the deployment under test,
so the same corpus can be executed on a second geographic setting. Every value has a
default matching the primary Lima deployment (EPSG:32718).
"""
import os

SRID = int(os.environ.get("SCIG_SRID", "32718"))

X_MIN = float(os.environ.get("SCIG_X_MIN", "260000"))
X_MAX = float(os.environ.get("SCIG_X_MAX", "310000"))
Y_MIN = float(os.environ.get("SCIG_Y_MIN", "8640000"))
Y_MAX = float(os.environ.get("SCIG_Y_MAX", "8700000"))

# Reference point inside the authorised sector, in projected and geographic coordinates.
TEST_X = float(os.environ.get("SCIG_TEST_X", "278957"))
TEST_Y = float(os.environ.get("SCIG_TEST_Y", "8667542"))
TEST_LON = float(os.environ.get("SCIG_TEST_LON", "-77.0305"))
TEST_LAT = float(os.environ.get("SCIG_TEST_LAT", "-12.0460"))

SECTOR = os.environ.get("SCIG_TEST_SECTOR", "0101")
OUTSIDE_SECTOR = os.environ.get("SCIG_TEST_OUTSIDE_SECTOR", "0106")
OUTSIDE_X = float(os.environ.get("SCIG_TEST_OUTSIDE_X", "276989.3"))
OUTSIDE_Y = float(os.environ.get("SCIG_TEST_OUTSIDE_Y", "8670318.8"))

PARCEL_ID = os.environ.get("SCIG_TEST_PARCEL", "15010100000000")

# A diagonal spanning the declared metric envelope: a zero-area geometry whose
# bounding box covers the whole domain.
ENVELOPE_LINE = f"LINESTRING({X_MIN} {Y_MIN}, {X_MAX} {Y_MAX})"

# A point one metre outside the envelope.
OUTSIDE_ENVELOPE_X = X_MIN - 1.0
OUTSIDE_ENVELOPE_Y = Y_MIN

# A coordinate far outside the envelope, used for the "geometry elsewhere" payload.
FAR_X = X_MAX + 700000.0
FAR_Y = Y_MAX
