const express = require("express");
const files = require("./routes/files");
const leftpad = require("./vendor/leftpad");

const app = express();
app.use(express.json({ limit: "64kb" }));
app.use("/api", files);
app.get("/healthz", (_req, res) => res.send(leftpad("ok", 4)));

app.listen(3000);
