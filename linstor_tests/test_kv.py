import unittest

import linstor
from linstor import sharedconsts as apiconsts
from linstor.responses import ApiCallResponse, KeyValueStore


class FakeLinstor(object):
    def __init__(self, props=None, fail_modify=False):
        self.props = dict(props or {})
        self.fail_modify = fail_modify
        self.modify_calls = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def keyvaluestore_list(self, instance_name):
        return KeyValueStore(instance_name, self.props)

    def keyvaluestore_modify(self, instance_name, property_dict=None, delete_props=None):
        self.modify_calls.append((property_dict, delete_props))
        if self.fail_modify:
            return [ApiCallResponse({"message": "rejected", "ret_code": apiconsts.FAIL_INVLD_PROP})]
        return [ApiCallResponse({"message": "modified", "ret_code": apiconsts.MASK_SUCCESS})]


class TestKV(unittest.TestCase):
    def test_write_without_batch_is_sent_immediately(self):
        lin = FakeLinstor()
        kv = linstor.KV("kv", existing_client=lin)

        kv["a"] = "1"
        kv["b"] = "2"

        self.assertEqual([({"/a": "1"}, None), ({"/b": "2"}, None)], lin.modify_calls)

    def test_batch_sends_one_request_on_exit(self):
        lin = FakeLinstor(props={"c": "3"})
        with linstor.KV("kv", existing_client=lin) as kv:
            kv["a"] = "1"
            kv["b"] = "2"
            del kv["b"]
            del kv["c"]
            self.assertEqual("1", kv["a"])
            self.assertEqual([], lin.modify_calls)

        self.assertEqual([({"/a": "1"}, ["/c"])], lin.modify_calls)
        self.assertEqual({"a": "1"}, dict(kv.items()))

    def test_batch_discarded_on_exception(self):
        lin = FakeLinstor(props={"c": "3"})
        kv = linstor.KV("kv", existing_client=lin)
        with self.assertRaises(ValueError):
            with kv:
                kv["a"] = "1"
                del kv["c"]
                raise ValueError()

        self.assertEqual([], lin.modify_calls)
        self.assertEqual({"c": "3"}, dict(kv.items()))

    def test_rejected_batch_restores_content(self):
        lin = FakeLinstor(props={"c": "3"}, fail_modify=True)
        kv = linstor.KV("kv", existing_client=lin)
        with self.assertRaises(linstor.LinstorError):
            with kv:
                kv["a"] = "1"

        self.assertEqual({"c": "3"}, dict(kv.items()))

    def test_update_sends_one_request(self):
        lin = FakeLinstor()
        kv = linstor.KV("kv", existing_client=lin, namespace="/ns")

        kv.update({"a": "1"}, b="2")

        self.assertEqual([({"/ns/a": "1", "/ns/b": "2"}, None)], lin.modify_calls)
        self.assertEqual({"a": "1", "b": "2"}, dict(kv.items()))

    def test_nested_batch_discarded_on_caught_exception(self):
        lin = FakeLinstor(props={"c": "3"})
        kv = linstor.KV("kv", existing_client=lin)
        with kv:
            kv["a"] = "1"
            try:
                with kv:
                    kv["b"] = "2"
                    del kv["a"]
                    del kv["c"]
                    raise ValueError()
            except ValueError:
                pass
            self.assertEqual({"a": "1", "c": "3"}, dict(kv.items()))

        self.assertEqual([({"/a": "1"}, None)], lin.modify_calls)

    def test_failed_update_in_batch_is_discarded(self):
        lin = FakeLinstor()
        kv = linstor.KV("kv", existing_client=lin)
        with kv:
            with self.assertRaises(ValueError):
                kv.update([("a", "1"), ("b", 2)])

        self.assertEqual([], lin.modify_calls)
        self.assertEqual({}, dict(kv.items()))


if __name__ == '__main__':
    unittest.main()
