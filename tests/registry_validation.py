"""Registry client names and enforced metering metadata."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def verify(binary, root):
    base = json.loads((Path(__file__).resolve().parents[1] / "deploy/kstack/control.json").read_bytes())
    original = base["routes"]["maas-models"]
    cfg = root / "control.json"
    out = root / "artifacts"

    def compile_routes(routes, accepted=False):
        cfg.write_text(json.dumps({"routes": routes}))
        result = subprocess.run([binary, "registry", "--config", cfg, "--output", out],
                                capture_output=True, text=True, timeout=10)
        if accepted:
            assert result.returncode == 0, result.stderr
            return json.loads((out / "openapi.json").read_bytes())["paths"]
        assert result.returncode != 0 and not (out / "manifest.json").exists(), result
        return result.stderr

    for other in ("foo_bar", "Foo.Bar", "foo:bar", "foo-bar", "foo..bar", "foo.bar"):
        error = compile_routes({"first": original | {"operation": "foo.bar"},
                                "second": original | {"operation": other, "path": "/v1/other"}})
        assert "foo.bar" in error and other in error, error
    print("PASS six Go and Rust identifier collisions rejected before emission")

    for field in ("metering_units", "quota_dimensions"):
        expected = original["contract"][field]
        for value in (None, [], {}, expected[:-1], expected + [expected[0]], expected[:-1] + ["extra"]):
            route = deepcopy(original)
            if value is None:
                del route["contract"][field]
            else:
                route["contract"][field] = value
            compile_routes({"route": route})
    chat = deepcopy(original)
    chat.update(operation="maas.chat.create", method="POST", path="/v1/chat/completions")
    chat["resource"]["kind"] = "model"
    compile_routes({"chat": chat})
    chat["contract"]["metering_units"] += ["prompt_tokens", "completion_tokens"]
    chat["contract"]["quota_dimensions"].reverse()
    spec = compile_routes({"models": original, "chat": chat}, accepted=True)
    for route in (original, chat):
        generated = spec[route["path"]][route["method"].lower()]["x-kense"]
        assert generated["meteringUnits"] == route["contract"]["metering_units"]
        assert generated["quotaDimensions"] == ["tenant", "project", "env"]
    for language, methods in {"rs": ["request_maas_chat_create", "request_maas_models_list"],
                              "go": ["RequestMaasChatCreate", "RequestMaasModelsList"]}.items():
        text = (out / f"client.{language}").read_text()
        assert all(text.count(method + "(") == 1 for method in methods)
    print("PASS 13 invalid metering declarations rejected. Two valid routes emit matching units and SDK methods")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(sys.argv[1]).resolve(), Path(tmp))
