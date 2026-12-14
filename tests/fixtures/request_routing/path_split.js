function download(req, res) {
  const name = req.query.file;
  return res.sendFile(path.join("/data", name));
}
