function unsafeView(req) {
  const path = req.query.name;
  return fs.readFileSync(path);
}
