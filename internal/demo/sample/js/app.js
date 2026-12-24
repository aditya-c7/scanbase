const { exec, execSync } = require("child_process");
const express = require("express");
const app = express();

function handle(user, html, db) {
  eval(user);
  const f = new Function("return " + user);
  document.body.innerHTML = html;
  const vnode = { dangerouslySetInnerHTML: { __html: html } };
  exec(`ls ${user}`);
  execSync("echo " + user);
  db.query(`SELECT * FROM users WHERE name = '${user}'`);
  const agent = { rejectUnauthorized: false };
  const cors = { origin: "*", credentials: true };
  return { f, vnode, agent, cors };
}

app.get("/search", (req, res) => {
  handle(req.query.q, req.query.html, db);
});

app.post("/login", (req, res) => {
  res.send("ok");
});

app.listen(8080, "0.0.0.0");
