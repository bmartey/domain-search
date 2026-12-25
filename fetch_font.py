"""Build step: download the Inter variable font (SIL OFL 1.1) from the npm registry and verify its checksum."""
import hashlib, io, pathlib, tarfile, urllib.request

URL = "https://registry.npmjs.org/@fontsource-variable/inter/-/inter-5.3.0.tgz"
SHA256 = "d26710dd38e7217484a1d47ee76c024977ec550548876f26d06ed1844af09a14"
OUT = pathlib.Path("static/fonts")

data = urllib.request.urlopen(URL, timeout=60).read()
if hashlib.sha256(data).hexdigest() != SHA256:
    raise SystemExit("Font package checksum mismatch - refusing to use it")
OUT.mkdir(parents=True, exist_ok=True)
with tarfile.open(fileobj=io.BytesIO(data)) as tar:
    for member, name in (("package/files/inter-latin-wght-normal.woff2", "inter-latin-wght-normal.woff2"),
                         ("package/LICENSE", "OFL.txt")):
        (OUT / name).write_bytes(tar.extractfile(member).read())
print("Inter font installed")
