"""One HTTPS GET with a Python HTTP client. Usage: py_client.py <client> <url>. Prints one JSON line of versions."""
import json
import os
import ssl
import sys

for name in list(os.environ):
    if name.lower() in ("http_proxy", "https_proxy", "all_proxy"):
        del os.environ[name]
client, url = sys.argv[1], sys.argv[2]
info = {"python": sys.version.split()[0], "tls_library": ssl.OPENSSL_VERSION.rsplit(" ", 3)[0]}

if client == "requests":
    import requests
    import urllib3
    info.update(requests=requests.__version__, urllib3=urllib3.__version__)
    requests.get(url, timeout=10)
elif client in ("httpx", "httpx-http2"):
    import httpx
    info.update(httpx=httpx.__version__)
    with httpx.Client(http2=client.endswith("http2"), timeout=10) as c:
        c.get(url)
elif client == "aiohttp":
    import asyncio

    import aiohttp
    info.update(aiohttp=aiohttp.__version__)

    async def go():
        async with aiohttp.ClientSession() as s:
            async with s.get(url) as r:
                await r.read()
    asyncio.run(go())
elif client == "urllib":
    import urllib.request
    urllib.request.urlopen(url, timeout=10).read()
elif client in ("openai", "anthropic"):
    # Newer SDK releases moved to another HTTP library; report whichever one this release pulled in.
    import importlib
    import importlib.metadata as md
    sdk = importlib.import_module(client)
    info[client] = sdk.__version__
    for dep in ("httpx", "httpx2", "httpcore", "httpcore2", "truststore"):
        try:
            info[dep] = md.version(dep)
        except md.PackageNotFoundError:
            pass
    make = sdk.OpenAI if client == "openai" else sdk.Anthropic
    try:
        sdk_client = make(api_key="sk-lab", base_url=url, max_retries=0, timeout=10)
        if client == "openai":
            sdk_client.models.list()
        else:
            sdk_client.messages.create(model="lab", max_tokens=1, messages=[{"role": "user", "content": "lab"}])
    except Exception as e:  # the lab server answers {} to everything, which the SDK rejects after the handshake
        info["sdk_error"] = type(e).__name__
elif client.startswith("curl_cffi"):
    import curl_cffi
    from curl_cffi import requests as creq
    info.update(curl_cffi=curl_cffi.__version__)
    target = client.partition(":")[2]
    creq.get(url, timeout=10, verify=os.environ["SSL_CERT_FILE"], **({"impersonate": target} if target else {}))
else:
    sys.exit(f"unknown client {client}")
print(json.dumps(info))
