import unittest
from unittest.mock import patch
from security_app.discovery import discover
from security_app.storage import DEFAULT_SETTINGS

class DiscoveryTests(unittest.TestCase):
    def test_scoped_candidates_auth_and_no_candidate_requests(self):
        requested = []
        resources = {'/': '<script src="/bundle.js"></script><script src="https://elsewhere.invalid/x.js"></script>',
                     '/bundle.js': 'fetch("/api/me?token=secret"); fetch("https://elsewhere.invalid/api/admin"); fetch("/api/users/${id}"); import("./chunk.js")',
                     '/chunk.js': 'const endpoint = "/rest/orders"; fetch("/api/me")'}
        def get(scan, path, **kwargs):
            requested.append((path, kwargs.get('role')))
            return {'status':200, 'text':resources[path], 'truncated':False}
        with patch('security_app.discovery.Scan.get',get):
            result = discover({'site_url':'http://localhost:9999','authorized':True,'auth_mode':'bearer','token_a':'secret'}, DEFAULT_SETTINGS)
        self.assertEqual({x['path'] for x in result['candidates']},{'/api/me','/rest/orders'})
        self.assertEqual(requested,[('/', 'a'),('/bundle.js','a'),('/chunk.js','a')])
        self.assertNotIn('secret',str(result))
    def test_authorization_required(self):
        with self.assertRaises(ValueError):
            discover({'site_url':'http://localhost:9999','authorized':False},DEFAULT_SETTINGS)
    def test_resource_failure_is_partial(self):
        with patch('security_app.discovery.Scan.get',side_effect=ValueError('private detail')):
            result=discover({'site_url':'http://localhost:9999','authorized':True},DEFAULT_SETTINGS)
        self.assertTrue(result['partial'])
        self.assertNotIn('private detail',str(result))
