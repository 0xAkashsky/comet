const express = require("express");
const fs = require("fs");
const path = require("path");
const { requireSession } = require("../lib/session");

const router = express.Router();
const EXPORT_ROOT = "/srv/exports";

router.get("/exports", requireSession, (req, res) => {
  fs.readdir(path.join(EXPORT_ROOT, String(req.session.tenantId)), (err, names) => {
    if (err) return res.status(500).end();
    res.json(names);
  });
});

router.get("/exports/download", requireSession, (req, res) => {
  const file = path.join(EXPORT_ROOT, String(req.session.tenantId), req.query.name);
  fs.createReadStream(file).on("error", () => res.status(404).end()).pipe(res);
});

module.exports = router;
