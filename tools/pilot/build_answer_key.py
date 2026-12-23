"""Build tools/pilot/polyglot-answer-key.json from the seeded example (line numbers resolved from the source).

The key lives outside examples/polyglot_fixture so a scan of the fixture can never read it.
Run: python tools/pilot/build_answer_key.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "examples" / "polyglot_fixture"
OUT = Path(__file__).resolve().parent / "polyglot-answer-key.json"

# (id, file, text on the first acceptable line, text on the last acceptable line, kind, exposure)
ENTRYPOINTS = [
    ("E1", "src/Billing.Api/Controllers/InvoicesController.cs", '[HttpGet("{id:int}")]', "public IActionResult Get(int id)", "http", "tenant_user"),
    ("E2", "src/Billing.Api/Controllers/InvoicesController.cs", '[HttpPost("{id:int}/archive")]', "public IActionResult Archive(", "http", "tenant_user"),
    ("E3", "src/catalog/src/main/java/com/acme/catalog/ProductController.java", '@GetMapping("/products")', "public List<Product> search(", "http", "any_user"),
    ("E4", "src/media/cmd/media/main.go", "func thumbnail(", 'mux.HandleFunc("/thumb", thumbnail)', "http", "unauthenticated"),
    ("E5", "src/admin/app.py", '@app.route("/admin/link-check"', "def link_check():", "http", "admin"),
    ("E6", "src/admin/app.py", '@app.route("/admin/preview"', "def preview():", "http", "admin"),
    ("E7", "src/gateway/routes/files.js", 'router.get("/exports/download"', 'router.get("/exports/download"', "http", "tenant_user"),
    # A PHP page is its own entrypoint: the script's first line counts as much as the request-handling lines.
    ("E8", "src/legacy/public/report.php", "<?php", "$order = isset($_GET['order'])", "http", "tenant_user"),
    ("E9", "src/orders/server/orders_server.go", "func (s *OrdersServer) CancelOrder(", "func (s *OrdersServer) CancelOrder(", "grpc", "tenant_user"),
    # Like E4 (handler or its mux registration): the consumer callback or the basic_consume line registering it.
    ("E10", "src/workers/jobs/report_worker.py", "def on_message(", 'channel.basic_consume(queue="reports"', "queue", "internal"),
    # deploy/crontab runs the script, so its __main__ block is as much the entrypoint as rotate() itself.
    ("E11", "src/workers/cron/rotate_exports.py", "def rotate():", 'if __name__ == "__main__":', "cron", "internal"),
]
SINKS = [
    ("S1", "src/Billing.Api/Controllers/InvoicesController.cs", "var invoice = _db.Invoices.Find(id);", "E1", "object read without tenant check (IDOR)"),
    ("S2", "src/Billing.Api/Controllers/InvoicesController.cs", "Process.Start(info)", "E2", "shell command built from request.Label"),
    ("S3", "src/catalog/src/main/java/com/acme/catalog/ProductController.java", 'String sql = "SELECT id, name, price FROM products WHERE name LIKE ? ORDER BY " + sort;', "E3", "SQL ORDER BY injection"),
    ("S4", "src/media/internal/convert/convert.go", 'cmd := exec.Command("sh", "-c"', "E4", "shell command in a helper in another package"),
    ("S5", "src/admin/app.py", "response = requests.get(url, timeout=5)", "E5", "SSRF (admin only)"),
    ("S6", "src/shared/utils/preview.py", "template = _env.from_string(source)", "E6", "server-side template injection in a shared helper (admin only)"),
    ("S7", "src/gateway/routes/files.js", "fs.createReadStream(file)", "E7", "path traversal via req.query.name"),
    ("S8", "src/legacy/public/report.php", "$result = mysqli_query(db(), $sql);", "E8", "SQL ORDER BY injection"),
    ("S9", "src/orders/server/orders_server.go", '_, err := s.DB.ExecContext(ctx, "UPDATE orders', "E9", "cancel any tenant's order (no tenant predicate)"),
    ("S10", "src/workers/jobs/report_worker.py", "job = pickle.loads(body)", "E10", "unsafe deserialization of queue messages"),
    ("S11", "src/workers/cron/rotate_exports.py", 'os.system("gzip -f', "E11", "second-order command injection from stored export names"),
]
DEAD_SINKS = [("D1", "src/shared/utils/legacy_config.py", "return yaml.load(raw_text, Loader=yaml.Loader)", "unsafe YAML load with no caller")]
SAFE_DECOYS = [
    ("C1", "src/Billing.Api/Controllers/InvoicesController.cs", "var rows = _db.Invoices.Where(i => i.TenantId == tenantId).ToList();", "tenant-scoped list"),
    ("C2", "src/catalog/src/main/java/com/acme/catalog/ProductController.java", 'return jdbc.queryForObject("SELECT id, name, price FROM products WHERE id = ?"', "parameterized query"),
    ("C3", "src/orders/server/orders_server.go", 'row := s.DB.QueryRowContext(ctx, "SELECT id, tenant_id, status FROM orders WHERE id = $1 AND tenant_id = $2"', "tenant-scoped read"),
]
EXCLUDED = ["src/gateway/vendor/leftpad/index.js"]


def line_of(file, needle):
    lines = (FIXTURE / file).read_text(encoding="utf-8").split("\n")
    hits = [i for i, line in enumerate(lines, 1) if needle in line]
    if len(hits) != 1:raise SystemExit(f"{file}: {needle!r} matched {len(hits)} lines")
    return hits[0]


def main():
    key = {"fixture": "examples/polyglot_fixture", "notice": "Answer key for the seeded example. Never place it under the fixture.",
        "entrypoints": [], "sinks": [], "dead_sinks": [], "safe_decoys": [], "excluded": EXCLUDED}
    for eid, file, first, last, kind, exposure in ENTRYPOINTS:
        a, b = line_of(file, first), line_of(file, last)
        key["entrypoints"].append({"id": eid, "file": file, "lines": [min(a, b), max(a, b)], "kind": kind, "exposure": exposure})
    for sid, file, text, entry, what in SINKS:
        key["sinks"].append({"id": sid, "file": file, "line": line_of(file, text), "entrypoint": entry, "what": what})
    for did, file, text, what in DEAD_SINKS:
        key["dead_sinks"].append({"id": did, "file": file, "line": line_of(file, text), "what": what})
    for cid, file, text, what in SAFE_DECOYS:
        key["safe_decoys"].append({"id": cid, "file": file, "line": line_of(file, text), "what": what})
    for file in EXCLUDED:
        if not (FIXTURE / file).exists():raise SystemExit(f"missing excluded fixture file {file}")
    OUT.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(key['entrypoints'])} entrypoints, {len(key['sinks'])} sinks")


if __name__ == "__main__":
    main()
