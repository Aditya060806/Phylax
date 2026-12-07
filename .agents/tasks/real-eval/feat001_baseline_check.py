import importlib.util, sys
sys.path.insert(0, "tests")
spec = importlib.util.spec_from_file_location("phylax._baseline_evaluation", r".agents\tasks\real-eval\baseline\phylax\evaluation.py")
base = importlib.util.module_from_spec(spec); spec.loader.exec_module(base)
import test_evaluation as t
t.evaluation = base
for name in ("test_static_only_uses_static_rows_on_both_sides", "test_held_out_family_keeps_mixed_family_groups_on_one_side"):
    try:
        getattr(t, name)(); print(name, "PASSED on baseline")
    except AssertionError:
        print(name, "FAILED on baseline (expected)")