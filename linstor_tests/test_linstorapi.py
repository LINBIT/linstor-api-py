import unittest
from linstor.linstorapi import Linstor, _join_host_port, _pquote


class TestLinstorApi(unittest.TestCase):

    def test_pquote(self):
        nodepath = _pquote("/v1/nodes")
        self.assertEqual("/v1/nodes", nodepath)
        nodepath = _pquote("/v1/nodes/{}", "lin1")
        self.assertEqual("/v1/nodes/lin1", nodepath)
        nodepath = _pquote("/v1/nodes/{}", '"lin1"')
        self.assertEqual("/v1/nodes/%22lin1%22", nodepath)

        query_params = {"nodes": ["lin1", "lin2"]}
        nodepath = _pquote("/v1/nodes", query_params=query_params)
        self.assertEqual("/v1/nodes?nodes=lin1&nodes=lin2", nodepath)

        vd_path = _pquote("/v1/resource-definitions/{}/volume-definitions/{}/encryption-passphrase", "rsc1", 0)
        self.assertEqual("/v1/resource-definitions/rsc1/volume-definitions/0/encryption-passphrase", vd_path)

        query_params = {"nodes": ['"lin1"', "lin2"]}
        nodepath = _pquote("/v1/nodes", query_params=query_params)
        self.assertEqual("/v1/nodes?nodes=%22lin1%22&nodes=lin2", nodepath)

        query_params = {"nodes": ['lin1', "lin2"], "resources": ["rsc1"]}
        rscs_path = _pquote("/v1/view/resources", query_params=query_params)
        self.assertTrue(rscs_path.startswith("/v1/view/resources?"))
        self.assertTrue("nodes=lin1&nodes=lin2" in rscs_path)
        self.assertTrue("resources=rsc1" in rscs_path)

        query_params = {"nodes": ['"lin1"', "lin2"], "resources": ["rsc1"]}
        rscs_path = _pquote("/v1/view/resources", query_params=query_params)
        self.assertTrue(rscs_path.startswith("/v1/view/resources?"))
        self.assertTrue("nodes=%22lin1%22&nodes=lin2" in rscs_path)
        self.assertTrue("resources=rsc1" in rscs_path)

    def test_join_host_port(self):
        self.assertEqual("[fd00::10]:3371", _join_host_port("fd00::10", 3371))
        self.assertEqual("10.0.0.1:3370", _join_host_port("10.0.0.1", 3370))
        self.assertEqual("ctrl.example:3370", _join_host_port("ctrl.example", 3370))

    def test_clone_started(self):
        # successful clones, and failed ones of controllers before 1.36.0, answer with an object
        started = Linstor._clone_started("src", "dst", {
            "location": "/v1/resource-definitions/src/clone/dst",
            "source_name": "src",
            "clone_name": "dst",
            "messages": [{"ret_code": 20447233, "message": "cloning"}]
        })
        self.assertEqual("/v1/resource-definitions/src/clone/dst", started.location)
        self.assertEqual("dst", started.clone_name)
        self.assertEqual(["cloning"], [x.message for x in started.messages])
        self.assertFalse(started.messages[0].is_error())

        # failed clones may answer with a plain list of api call responses
        failed = Linstor._clone_started("src", "dst", [
            {"ret_code": -4611686018427387603, "message": "Resource definition 'src' not found."}
        ])
        self.assertEqual("/v1/resource-definitions/src/clone/dst", failed.location)
        self.assertEqual("src", failed.source_name)
        self.assertEqual("dst", failed.clone_name)
        self.assertEqual(["Resource definition 'src' not found."], [x.message for x in failed.messages])
        self.assertTrue(failed.messages[0].is_error())

        # clones requested by external name only have no clone name
        self.assertEqual("__invalid_name__", Linstor._clone_started("src", None, []).clone_name)
