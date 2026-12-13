import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="muzzstack-test-")
os.environ["MUZZSTACK_DEV"] = "1"
os.environ["MUZZSTACK_DB"] = str(Path(_tmp) / "panel.db")
os.environ["MUZZSTACK_PREFIX"] = str(Path(_tmp) / "root")
os.environ["MUZZSTACK_DRY_RUN"] = "1"
os.environ["MUZZSTACK_REQUIRE_ADMIN_2FA"] = "0"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
