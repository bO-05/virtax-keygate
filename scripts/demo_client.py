import urllib.request, urllib.error, json, os, ssl, sys
BASE=os.environ.get('KEYGATE_URL','http://169.254.169.254')
CTX=ssl.create_default_context(cafile=os.environ['KEYGATE_CA']) if os.environ.get('KEYGATE_CA') else None
def call(method,path,token=None):
    req=urllib.request.Request(BASE+path,method=method,data=b"{}" if method=="POST" else None,headers={"Content-Type":"application/json",**({"Authorization":"Bearer "+token} if token else {})})
    try:
        with urllib.request.urlopen(req,timeout=5,context=CTX) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
print("whoami",call("GET","/keygate/whoami"))
try: tok=open("/tmp/keygate-token").read().strip()
except Exception:
    st,out=call("POST","/keygate/register"); print("register",st,out); tok=json.loads(out)["dummy_token"]; open("/tmp/keygate-token","w").write(tok)
print("token_prefix",tok[:8])
print("allowlisted",call("GET","/v1/charges",tok))
print("denied-route",call("GET","/admin/keys",tok))
print("unknown-token",call("GET","/v1/charges","dmy_nope"))
