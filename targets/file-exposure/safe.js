function safeView(req) {
  if (req.query.name !== "guide") throw new Error("not allowed");
  return fs.readFileSync("/safe/guide.txt");
}
