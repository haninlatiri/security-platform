"""Harmless behavioral evidence for the three declared benchmark weaknesses."""
import base64
import hashlib
import json
import urllib.parse
import urllib.request


def validate_target(url):
    def get(path):
        with urllib.request.urlopen(url+path, timeout=5) as response:
            return response.headers.get('Content-Type',''), response.read().decode()
    marker='<script>window.__lab_marker=1</script>'
    content_type, body=get('/echo?'+urllib.parse.urlencode({'q':marker}))
    xss=marker in body and 'text/html' in content_type
    _,body=get('/hash?password=lab-test')
    md5=json.loads(body).get('passwordHash') == hashlib.md5(b'lab-test').hexdigest()
    encode=lambda data:base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip('=')
    token=encode({'alg':'HS256','typ':'JWT'})+'.'+encode({'role':'admin'})+'.invalidsignature'
    _,body=get('/token?'+urllib.parse.urlencode({'token':token}))
    jwt=json.loads(body).get('protectedData')=='lab-private'
    result={'reflected-xss':{'passed':xss,'evidence':'Unescaped marker reflected in text/html. Browser execution not tested.'},
            'md5-password':{'passed':md5,'evidence':'Known sample password returns unsalted MD5.'},
            'jwt-unverified':{'passed':jwt,'evidence':'Invalidly signed admin test token grants access to fictional lab-private data.'}}
    if not all(r['passed'] for r in result.values()):
        raise RuntimeError('Le comportement du corpus ne correspond plus à la vérité terrain déclarée')
    return result
