"""Deprecated alias for `alharazin_security` (Alharazin Security, formerly SDI-Drift).

`import sdi_drift` and `import sdi_drift.<module>` return the SAME module objects as `alharazin_security.<module>`
(no second copy, so isinstance checks, module state and monkeypatching behave identically). `python -m sdi_drift`
and `python -m sdi_drift.<module>` run the new code. New code should import `alharazin_security`."""
import importlib
import importlib.abc
import importlib.util
import sys
import warnings

_NEW = "alharazin_security"
warnings.warn("the 'sdi_drift' package is deprecated; import 'alharazin_security' (Alharazin Security, formerly SDI-Drift)",
              DeprecationWarning, stacklevel=2)


class _AliasLoader(importlib.abc.Loader):
    def __init__(self, real):
        self.real = real

    def create_module(self, spec):
        return importlib.import_module(self.real)

    def exec_module(self, module):
        pass

    def get_code(self, fullname):  # used by `python -m sdi_drift.<module>` (runpy)
        spec = importlib.util.find_spec(self.real)
        return spec.loader.get_code(self.real)


class _AliasFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if not fullname.startswith(__name__ + "."):
            return None
        real = _NEW + fullname[len(__name__):]
        real_spec = importlib.util.find_spec(real)
        if real_spec is None:
            return None
        spec = importlib.util.spec_from_loader(fullname, _AliasLoader(real), is_package=real_spec.submodule_search_locations is not None)
        return spec


if not any(isinstance(f, _AliasFinder) for f in sys.meta_path):
    sys.meta_path.insert(0, _AliasFinder())

_real = importlib.import_module(_NEW)
globals().update({k: v for k, v in vars(_real).items() if not k.startswith("__") or k in ("__version__", "__all__")})
