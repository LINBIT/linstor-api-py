import copy
import pickle
import unittest

import linstor
from linstor import sharedconsts as apiconsts
from linstor.responses import ApiCallResponse, ResourceGroupResponse, VolumeGroupResponse


class FakeLinstor(object):
    def __init__(self, props=None, fail_modify=False):
        self.rg_data = {
            "name": "rg",
            "description": "",
            "props": dict(props or {}),
            "select_filter": {"place_count": 2},
        }
        self.fail_modify = fail_modify
        self.modify_calls = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def resource_group_list_raise(self, filter_by_resource_groups=None):
        return ResourceGroupResponse([self.rg_data])

    def volume_group_list_raise(self, name):
        return VolumeGroupResponse([{"volume_number": 0}])

    def resource_group_modify(self, name, **kwargs):
        self.modify_calls.append(kwargs)
        if self.fail_modify:
            return [ApiCallResponse({"message": "rejected", "ret_code": apiconsts.FAIL_INVLD_PROP})]
        return [ApiCallResponse({"message": "modified", "ret_code": apiconsts.MASK_SUCCESS})]


class TestResourceGroup(unittest.TestCase):
    def test_setter_sends_only_the_change(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        rg.description = "new"

        self.assertEqual([{"description": "new"}], lin.modify_calls)
        self.assertEqual("new", rg.description)

    def test_assigned_value_is_sent_even_if_cached(self):
        lin = FakeLinstor(props={"Aux/a": "1"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        rg.redundancy = "2"
        rg.property_dict["Aux/a"] = "1"

        self.assertEqual([{"place_count": 2}, {"property_dict": {"Aux/a": "1"}}], lin.modify_calls)

    def test_in_place_list_change_is_sent(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        rg.replicas_on_same = ["Aux/rack"]
        rg.replicas_on_same += ["Aux/zone"]

        self.assertEqual([{"replicas_on_same": ["Aux/rack"]},
                          {"replicas_on_same": ["Aux/rack", "Aux/zone"]}], lin.modify_calls)
        self.assertEqual(["Aux/rack", "Aux/zone"], rg.replicas_on_same)

    def test_caller_list_is_not_aliased(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        mine = ["p1"]
        rg.storage_pool = mine
        mine.append("p2")
        self.assertEqual(["p1"], rg.storage_pool)
        rg.storage_pool = mine

        self.assertEqual([{"storage_pool": ["p1"]}, {"storage_pool": ["p1", "p2"]}], lin.modify_calls)

    def test_in_place_change_discarded_on_exception(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)
        rg.x_replicas_on_different = {"Aux/zone": 1}

        with self.assertRaises(ValueError):
            with rg:
                x = rg.x_replicas_on_different
                x["Aux/zone"] = 2
                rg.x_replicas_on_different = x
                raise ValueError()

        self.assertEqual({"Aux/zone": 1}, rg.x_replicas_on_different)

    def test_none_changes_nothing(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        with rg:
            rg.description = None
            self.assertEqual("", rg.description)

        self.assertEqual([], lin.modify_calls)
        self.assertEqual("", rg.description)

    def test_batch_applies_on_exit(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user", "Aux/old": "1"})
        with linstor.ResourceGroup("rg", existing_client=lin) as rg:
            rg.description = "new"
            rg.redundancy = 3
            rg.property_dict["DrbdOptions/Resource/quorum"] = "majority"
            del rg.property_dict["Aux/old"]
            self.assertEqual([], lin.modify_calls)
            self.assertEqual(3, rg.redundancy)

        self.assertEqual([{
            "description": "new",
            "place_count": 3,
            "property_dict": {"DrbdOptions/Resource/quorum": "majority"},
            "delete_props": ["Aux/old"],
        }], lin.modify_calls)
        self.assertEqual(
            {"Internal/Drbd/QuorumSetBy": "user", "DrbdOptions/Resource/quorum": "majority"},
            rg.property_dict)

    def test_property_dict_assignment_merges(self):
        lin = FakeLinstor(props={"Aux/a": "1"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        rg.property_dict = {"Aux/b": "2"}

        self.assertEqual([{"property_dict": {"Aux/b": "2"}}], lin.modify_calls)
        self.assertEqual({"Aux/a": "1", "Aux/b": "2"}, rg.property_dict)

    def test_property_dict_read_change_assign_back(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user", "Aux/a": "1"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        existing = rg.property_dict
        existing.update({"Aux/a": "2", "Aux/b": "3"})
        rg.property_dict = existing

        self.assertEqual([{"property_dict": {"Aux/a": "2", "Aux/b": "3"}}], lin.modify_calls)

    def test_property_dict_assign_back_in_batch_sends_only_changes(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user", "Aux/a": "1", "Aux/old": "1"})
        with linstor.ResourceGroup("rg", existing_client=lin) as rg:
            del rg.property_dict["Aux/old"]
            existing = rg.property_dict
            existing["Aux/a"] = "2"
            rg.property_dict = existing

        self.assertEqual([{"property_dict": {"Aux/a": "2"}, "delete_props": ["Aux/old"]}], lin.modify_calls)

    def test_deleting_key_set_in_same_batch_sends_nothing(self):
        lin = FakeLinstor(props={"Aux/a": "1"})
        with linstor.ResourceGroup("rg", existing_client=lin) as rg:
            rg.property_dict["Aux/new"] = "x"
            del rg.property_dict["Aux/new"]
            rg.property_dict["Aux/a"] = "2"
            del rg.property_dict["Aux/a"]

        self.assertEqual([{"delete_props": ["Aux/a"]}], lin.modify_calls)
        self.assertEqual({}, rg.property_dict)

    def test_copying_property_dict_sends_nothing(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        for copied in (copy.copy(rg.property_dict), copy.deepcopy(rg.property_dict),
                       pickle.loads(pickle.dumps(rg.property_dict))):
            self.assertIs(dict, type(copied))
            self.assertEqual({"Internal/Drbd/QuorumSetBy": "user"}, copied)
        self.assertEqual([], lin.modify_calls)

    def test_in_place_property_changes_apply_immediately(self):
        lin = FakeLinstor(props={"Internal/Drbd/QuorumSetBy": "user", "Aux/a": "1"})
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        rg.property_dict["Aux/b"] = "2"
        del rg.property_dict["Aux/a"]
        rg.property_dict.update({"Aux/c": "3"})
        self.assertEqual("3", rg.property_dict.pop("Aux/c"))

        self.assertEqual([
            {"property_dict": {"Aux/b": "2"}},
            {"delete_props": ["Aux/a"]},
            {"property_dict": {"Aux/c": "3"}},
            {"delete_props": ["Aux/c"]},
        ], lin.modify_calls)
        self.assertEqual({"Internal/Drbd/QuorumSetBy": "user", "Aux/b": "2"}, rg.property_dict)

    def test_stale_property_dict_only_sends_its_own_change(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)
        stale = rg.property_dict

        rg.property_dict = {"Aux/a": "1"}
        stale["Aux/b"] = "2"

        self.assertEqual([{"property_dict": {"Aux/a": "1"}}, {"property_dict": {"Aux/b": "2"}}],
                         lin.modify_calls)
        self.assertEqual({"Aux/a": "1", "Aux/b": "2"}, rg.property_dict)

    def test_rejected_property_change_keeps_dict_unchanged(self):
        lin = FakeLinstor(fail_modify=True)
        rg = linstor.ResourceGroup("rg", existing_client=lin)
        props = rg.property_dict

        with self.assertRaises(linstor.LinstorError):
            props["Aux/a"] = "1"
        self.assertEqual({}, props)
        self.assertEqual({}, rg.property_dict)

    def test_batch_discarded_on_exception(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)
        with self.assertRaises(ValueError):
            with rg:
                rg.description = "new"
                raise ValueError()

        self.assertEqual([], lin.modify_calls)
        self.assertEqual("", rg.description)

    def test_nested_batch_discarded_on_caught_exception(self):
        lin = FakeLinstor()
        rg = linstor.ResourceGroup("rg", existing_client=lin)
        with rg:
            rg.redundancy = 3
            try:
                with rg:
                    rg.description = "inner"
                    raise ValueError()
            except ValueError:
                pass
            self.assertEqual("", rg.description)

        self.assertEqual([{"place_count": 3}], lin.modify_calls)

    def test_rejected_modify_raises(self):
        lin = FakeLinstor(fail_modify=True)
        rg = linstor.ResourceGroup("rg", existing_client=lin)

        with self.assertRaises(linstor.LinstorError):
            rg.description = "new"
        self.assertEqual("", rg.description)


if __name__ == '__main__':
    unittest.main()
