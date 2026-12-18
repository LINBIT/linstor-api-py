"""
ResourceGroup module
"""

import copy

import linstor.errors
from linstor.resource import _Client, Resource

_MODIFY_ARGS = {
    "_description": "description",
    "_redundancy": "place_count",
    "_storage_pool_list": "storage_pool",
    "_do_not_place_with": "do_not_place_with",
    "_do_not_place_with_regex": "do_not_place_with_regex",
    "_replicas_on_same": "replicas_on_same",
    "_replicas_on_different": "replicas_on_different",
    "_x_replicas_on_different": "x_replicas_on_different",
    "_diskless_on_remaining": "diskless_on_remaining",
    "_layer_list": "layer_list",
    "_provider_list": "provider_list",
}


class ResourceGroup(object):
    """
    A LINSTOR resource group, created on the controller if it does not exist yet.

    Setting an attribute sends just that value to the controller, even if it equals the cached one.
    Assigning ``None`` changes nothing. To apply several changes in a single request, use the object as a
    context manager; the changes are sent when the outermost block exits. The changes made in a block that
    raises are dropped, also in a nested block whose exception is caught::

        with linstor.ResourceGroup("rg", existing_client=lin) as rg:
            rg.redundancy = 3
            rg.description = "three replicas"
            rg.property_dict["DrbdOptions/Resource/quorum"] = "majority"
            del rg.property_dict["Aux/obsolete"]

    :raises LinstorError: If the controller rejects a change.
    """

    def __init__(self, name, uri='linstor://localhost', existing_client=None, agent_info=""):
        self._name = name
        self._uri = uri
        self.client = _Client(uri, agent_info=agent_info)
        self._existing_client = existing_client

        self._description = None
        self._redundancy = None
        self._storage_pool_list = None
        self._do_not_place_with = None
        self._do_not_place_with_regex = None
        self._replicas_on_same = None
        self._replicas_on_different = None
        self._x_replicas_on_different = None
        self._diskless_on_remaining = None
        self._layer_list = None
        self._provider_list = None
        self._property_dict = None

        self._nr_volumes = 0
        self._nr_volumes_default = 1

        self._pending = {}
        # pending changes as they were when each open ``with`` block was entered
        self._batch_saved = []

        self._update_or_create()

    def __enter__(self):
        self._batch_saved.append(copy.deepcopy(self._pending))
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        saved = self._batch_saved.pop()
        if exc_type is not None:
            # also for a nested block whose exception is caught by an outer one
            self._pending = saved
        elif not self._batch_saved:
            self._apply()
        return False

    def _get(self, attr):
        # copies, so that changing a returned list or dict in place never alters the cache
        if attr in self._pending:
            return copy.deepcopy(self._pending[attr])
        return copy.deepcopy(getattr(self, attr))

    def _set(self, attr, value):
        if value is None:
            return
        self._pending[attr] = copy.deepcopy(value)
        if not self._batch_saved:
            self._apply()

    def _pending_property_dict(self):
        if "_property_dict" not in self._pending:
            self._pending["_property_dict"] = dict(self._property_dict or {})
        return self._pending["_property_dict"]

    def _apply(self):
        """
        Sends the explicitly assigned attributes and the properties that differ from the cached ones.
        """
        pending, self._pending = self._pending, {}

        assigned = dict((attr, value) for attr, value in pending.items() if attr in _MODIFY_ARGS)
        modify_args = dict((_MODIFY_ARGS[attr], value) for attr, value in assigned.items())

        current_props = self._property_dict or {}
        wanted_props = pending.get("_property_dict", current_props)
        override_props = dict((k, v) for k, v in wanted_props.items() if current_props.get(k) != v)
        delete_props = [k for k in current_props if k not in wanted_props]
        if override_props:
            modify_args["property_dict"] = override_props
        if delete_props:
            modify_args["delete_props"] = delete_props

        if modify_args:
            with self._get_connection() as lin:
                rs = lin.resource_group_modify(self._name, **modify_args)
            if not linstor.Linstor.all_api_responses_no_error(rs):
                raise linstor.LinstorError('Could not modify resource group {}: {}'.format(
                    self._name, linstor.Linstor.filter_api_call_response_errors(rs)[0]))

            for attr, value in assigned.items():
                setattr(self, attr, value)
            self._property_dict = dict(wanted_props)

        if "_nr_volumes" in pending:
            self._set_nr_volumes(pending["_nr_volumes"])

    def _get_connection(self):
        if self._existing_client:
            return self._existing_client
        return linstor.MultiLinstor(self.client.uri_list, self.client.timeout, self.client.keep_alive,
                                    self.client.agent_info)

    @property
    def name(self):
        """
        Returns the name of the ResourceGroup

        :return: The name of a Resource Group.
        :rtype: str
        """
        return self._name

    @name.setter
    def name(self, name):
        if self._name is not None:
            raise linstor.LinstorReadOnlyAfterSetError('This is a read-only property')
        self._name = name

    @property
    def description(self):
        """
        Returns the description of the ResourceGroup

        :return: The description of a Resource Group.
        :rtype: str
        """
        return self._get("_description")

    @description.setter
    def description(self, description):
        self._set("_description", description)

    @property
    def redundancy(self):
        """
        Returns the redundancy of the ResourceGroup

        :return: The redundancy of a Resource Group.
        :rtype: int
        """
        return self._get("_redundancy")

    @redundancy.setter
    def redundancy(self, redundancy):
        self._set("_redundancy", int(redundancy) if redundancy is not None else None)

    @property
    def storage_pool(self):
        """
        Returns the storage_pool of the ResourceGroup

        :return: The storage_pool of a Resource Group.
        :rtype: str|list[str]
        """
        return self._get("_storage_pool_list")

    @storage_pool.setter
    def storage_pool(self, storage_pool):
        if storage_pool is not None and not isinstance(storage_pool, list):
            storage_pool = [storage_pool]
        self._set("_storage_pool_list", storage_pool)

    @property
    def do_not_place_with(self):
        """
        Returns the do_not_place_with of the ResourceGroup

        :return: The do_not_place_with of a Resource Group.
        :rtype: list[str]
        """
        return self._get("_do_not_place_with")

    @do_not_place_with.setter
    def do_not_place_with(self, do_not_place_with):
        self._set("_do_not_place_with", do_not_place_with)

    @property
    def do_not_place_with_regex(self):
        """
        Returns the do_not_place_with_regex of the ResourceGroup

        :return: The do_not_place_with_regex of a Resource Group.
        :rtype: str
        """
        return self._get("_do_not_place_with_regex")

    @do_not_place_with_regex.setter
    def do_not_place_with_regex(self, do_not_place_with_regex):
        self._set("_do_not_place_with_regex", do_not_place_with_regex)

    @property
    def replicas_on_same(self):
        """
        Returns the replicas_on_same of the ResourceGroup

        :return: The replicas_on_same of a Resource Group.
        :rtype: list[str]
        """
        return self._get("_replicas_on_same")

    @replicas_on_same.setter
    def replicas_on_same(self, replicas_on_same):
        self._set("_replicas_on_same", replicas_on_same)

    @property
    def replicas_on_different(self):
        """
        Returns the replicas_on_different of the ResourceGroup

        :return: The replicas_on_different of a Resource Group.
        :rtype: list[str]
        """
        return self._get("_replicas_on_different")

    @property
    def x_replicas_on_different(self):
        """
        Returns the x_replicas_on_different of the ResourceGroup

        :return: The x_replicas_on_different of a Resource Group.
        :rtype: dict[str, int]
        """
        return self._get("_x_replicas_on_different")

    @replicas_on_different.setter
    def replicas_on_different(self, replicas_on_different):
        self._set("_replicas_on_different", replicas_on_different)

    @x_replicas_on_different.setter
    def x_replicas_on_different(self, x_replicas_on_different):
        self._set("_x_replicas_on_different", x_replicas_on_different)

    @property
    def diskless_on_remaining(self):
        """
        Returns the diskless_on_remaining of the ResourceGroup

        :return: The diskless_on_remaining of a Resource Group.
        :rtype: bool
        """
        return self._get("_diskless_on_remaining")

    @diskless_on_remaining.setter
    def diskless_on_remaining(self, diskless_on_remaining):
        self._set("_diskless_on_remaining", diskless_on_remaining)

    def _set_nr_volumes(self, nr_volumes):
        have = self._nr_volumes
        want = nr_volumes
        if have == want:
            return True

        if want < 1:
            raise linstor.LinstorError("A resource group needs at least one volume group")

        with self._get_connection() as lin:
            # inc/dec per interation to keep correct count if we fail in the middle
            if have < want:  # increase
                for v in range(have, want):
                    lin.volume_group_create(self._name, volume_nr=v)
                    self._nr_volumes += 1
            elif have > want:  # decrease
                for v in range(have, want, -1):
                    lin.volume_group_delete(self._name, v - 1)
                    self._nr_volumes -= 1
            # else ==, done

        return True

    @property
    def nr_volumes(self):
        """
        Returns the number of volumes of the ResourceGroup

        :return: The number of volumes of a Resource Group.
        :rtype: int
        """
        return self._get("_nr_volumes")

    @nr_volumes.setter
    def nr_volumes(self, nr_volumes):
        self._set("_nr_volumes", nr_volumes)

    @property
    def layer_list(self):
        """
        Returns the layer list of the ResourceGroup

        :return: The layer list of a Resource Group.
        :rtype: list[str]
        """
        return self._get("_layer_list")

    @layer_list.setter
    def layer_list(self, layer_list):
        self._set("_layer_list", layer_list)

    @property
    def provider_list(self):
        """
        Returns the provider list of the ResourceGroup

        :return: The provider list of a Resource Group.
        :rtype: list[str]
        """
        return self._get("_provider_list")

    @provider_list.setter
    def provider_list(self, provider_list):
        self._set("_provider_list", provider_list)

    @property
    def property_dict(self):
        """
        Returns the property dict of the ResourceGroup

        :return: The property dict of a Resource Group.
        Inside a ``with`` block the returned dict is the pending working copy, so changing it in place
        (including ``del``) is applied on exit. Outside of it, a copy is returned and assigning a dict
        merges the given keys into the existing properties.

        :return: The property dict of a Resource Group.
        :rtype: dict[str, str]
        """
        if self._batch_saved:
            return self._pending_property_dict()
        return dict(self._property_dict or {})

    @property_dict.setter
    def property_dict(self, property_dict):
        props = self._pending_property_dict()
        props.update(property_dict)
        if not self._batch_saved:
            self._apply()

    def delete(self):
        """
        Deletes the ResourceGroup
        """
        with self._get_connection() as lin:
            lin.resource_group_delete(self._name)
        return True

    def create_resource(self, resource_name, vlm_sizes):
        """
        Create resource with values.

        :param str resource_name: Name of the resource to create.
        :param list[str] vlm_sizes: Volume definitions to spawn
        :return: Resource object of the newly created resource definition
        :rtype: linstor.resource.Resource
        """
        r = Resource.from_resource_group(self._uri, self._name, resource_name, vlm_sizes,
                                         timeout=self.client.timeout, keep_alive=self.client.keep_alive,
                                         existing_client=self._existing_client, agent_info=self.client.agent_info)
        r.client.keep_alive = self.client.keep_alive
        r.client.timeout = self.client.timeout
        r.client.agent_info = self.client.agent_info
        return r

    def query_max_volume_size(self):
        """
        Queries maximum volume size from the given resource group and returns all possible candidates
        """
        with self._get_connection() as lin:
            return lin.resource_group_qmvs(self._name)

    def _create(self):
        with self._get_connection() as lin:
            lin.resource_group_create(self._name)

        return True

    def _update(self):
        with self._get_connection() as lin:
            rgs = lin.resource_group_list_raise(filter_by_resource_groups=[self._name]).resource_groups
            rg = rgs[0]
            self._name = rg.name
            self._description = rg.description
            sf = rg.select_filter
            self._redundancy = sf.place_count
            self._storage_pool_list = sf.storage_pool_list
            self._do_not_place_with = sf.not_place_with_rsc
            self._do_not_place_with_regex = sf.not_place_with_rsc_regex
            self._replicas_on_same = sf.replicas_on_same
            self._replicas_on_different = sf.replicas_on_different
            self._x_replicas_on_different = sf.x_replicas_on_different
            self._diskless_on_remaining = sf.diskless_on_remaining
            self._layer_list = sf.layer_stack
            self._provider_list = sf.provider_list
            self._property_dict = rg.properties

            self._nr_volumes = len(lin.volume_group_list_raise(self._name).volume_groups)

        return True

    def _update_or_create(self):
        with self._get_connection() as lin:
            rgs = lin.resource_group_list_raise(filter_by_resource_groups=[self._name]).resource_groups
            if len(rgs) == 0:  # does not exist yet
                self._create()
                self._set_nr_volumes(self._nr_volumes_default)

        return self._update()
