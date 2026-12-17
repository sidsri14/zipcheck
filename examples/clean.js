const path = require("path");
for (const name of zf.getnames()) {
  const target = path.resolve(dest, path.basename(name));
  if (!target.startsWith(path.resolve(dest))) throw new Error("zip slip");
  zf.extract(name, dest);
}
