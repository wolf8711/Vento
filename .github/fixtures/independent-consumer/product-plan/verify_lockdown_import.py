import importlib.util
from pathlib import Path
p=Path(__file__).resolve().parent.parent/"lockdown"/"verify-lockdown.py"
spec=importlib.util.spec_from_file_location("lockdown_oracle",p)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
check=module.check
