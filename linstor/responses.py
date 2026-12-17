"""
Linstor response module

Contains various classes of linstorapi responses wrappers.
"""
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, List

import linstor.sharedconsts as apiconsts
from .errors import LinstorError

# Matches RFC 3339 / ISO 8601 datetimes, e.g. "2026-06-11T23:52:29.479092777+00:00".
# We parse the components by hand because datetime.fromisoformat() does not exist on
# Python 3.6 and, even on newer versions, rejects fractions with more than 6 digits
# (the controller reports nanoseconds) as well as a bare 'Z' suffix before 3.11.
_ISO_DATETIME_RE = re.compile(
    r'^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})'
    r'[T ]'
    r'(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})'
    r'(?:\.(?P<fraction>\d+))?'
    r'(?P<tz>Z|[+-]\d{2}:?\d{2})?$'
)


class RESTMessageResponse(object):
    """
    A base protobuf wrapper class, all api response use.
    """

    def __init__(self, rest_data):
        self._rest_data = rest_data

    def data(self, version):
        """
        Returns a specific version data format.
        :param str version:
        :return:
        """
        if version == "v0":
            return self.data_v0
        return self.data_v1

    @property
    def data_v0(self):
        return self._rest_data

    @property
    def data_v1(self):
        return self._rest_data

    @classmethod
    def _unix_epoch_field_value(cls, unix_epoch_val):
        dt = datetime.fromtimestamp(unix_epoch_val / 1000)
        return dt.replace(microsecond=(unix_epoch_val % 1000) * 1000)

    def __nonzero__(self):
        return self.__bool__()

    def __bool__(self):
        return True

    def __str__(self):
        return str(self._rest_data)

    def __repr__(self):
        return "RESTMessageResponse(" + repr(self._rest_data) + ")"


class ApiCallResponse(RESTMessageResponse):
    """
    This is a wrapper class for a proto MsgApiCallResponse.
    It provides some additional methods for easier state checking of the ApiCallResponse.
    """

    def __init__(self, rest_data):
        super(ApiCallResponse, self).__init__(rest_data)

    @classmethod
    def from_json(cls, json_data):
        """
        Creates a ApiCallResponse from a data block.

        :param json_data: Parsed json data with "ret_code", "message" and "details" fields.
        :return: a new ApiCallResponse()
        """
        return ApiCallResponse(json_data)

    @classmethod
    def from_str(cls, message, code=None):
        return ApiCallResponse({"message": message, "ret_code": apiconsts.FAIL_UNKNOWN_ERROR})

    def is_error(self, code=None):
        """
        Returns True if the ApiCallResponse is any error and "code" is unset.
        If "code" is set, return True if the given "code" matches the response code.

        :return: True if it is any error and "code" unset.
                 If "code" is set return True if "code" matches
                 response code. In any other cases (e.g., not an error at all), return False.
        """
        if self.ret_code & apiconsts.MASK_ERROR != apiconsts.MASK_ERROR:
            return False  # not an error at all

        return ((code & self.ret_code) == code) if code else True

    def is_warning(self):
        """
        Returns True if the ApiCallResponse is a warning.

        :return: True if it is a warning.
        """
        return True if self.ret_code & apiconsts.MASK_WARN == apiconsts.MASK_WARN else False

    def is_info(self):
        """
        Returns True if the ApiCallResponse is an info.

        :return: True if it is an info.
        """
        return True if self.ret_code & apiconsts.MASK_INFO == apiconsts.MASK_INFO else False

    def is_success(self):
        """
        Returns True if the ApiCallResponse is a success message.

        :return: True if it is a success message.
        """
        return not self.is_error() and not self.is_warning() and not self.is_info()

    @property
    def ret_code(self):
        """
        Returns the numeric return code mask.

        :return: Return code mask value
        """
        return self._rest_data["ret_code"]

    @property
    def message(self):
        return self._rest_data.get("message")

    @property
    def cause(self):
        return self._rest_data.get("cause")

    @property
    def correction(self):
        return self._rest_data.get("correction")

    @property
    def details(self):
        return self._rest_data.get("details")

    @property
    def object_refs(self):
        """
        Returns a dict generator with the object_references.

        :return: Dict with object references
        :rtype: dict[str, str]
        """
        return self._rest_data.get("obj_refs", {})

    @property
    def error_report_ids(self):
        return self._rest_data.get("error_report_ids", [])

    @property
    def data_v0(self):
        d = {
            "ret_code": self.ret_code,
            "message": self.message
        }
        if self.cause:
            d["cause"] = self.cause
        if self.correction:
            d["correction"] = self.correction
        if self.details:
            d["details"] = self.details
        if self.object_refs:
            d["object_refs"] = [{"key": x, "value": self.object_refs[x]} for x in self.object_refs]
        if self.error_report_ids:
            d["error_report_ids"] = self.error_report_ids
        return d

    def __eq__(self, other):
        if isinstance(other, ApiCallResponse):
            return self.__hash__() == other.__hash__()
        return False

    def __hash__(self):
        return hash((self.ret_code, self.message))

    def __str__(self):
        st_str = "SUCC"
        if self.is_error():
            st_str = "ERRO"
        elif self.is_info():
            st_str = "INFO"
        elif self.is_warning():
            st_str = "WARN"

        return st_str + ":" + (self.message if self.message else "NoneType")


class ErrorReport(RESTMessageResponse):
    def __init__(self, data):
        super(ErrorReport, self).__init__(data)

    @property
    def datetime(self):
        dt = datetime.fromtimestamp(self._rest_data["error_time"] / 1000)
        return dt.replace(microsecond=(self._rest_data["error_time"] % 1000) * 1000)

    @property
    def id(self):
        return self._rest_data['filename'][len("ErrorReport-"):-len(".log")]

    @property
    def text(self):
        return self._rest_data.get("text")

    @property
    def node_name(self):
        return self._rest_data.get("node_name")

    @property
    def node_names(self):
        return self._rest_data.get("node_name")

    @property
    def module(self):
        return self._rest_data.get("module", "")

    @property
    def version(self):
        return self._rest_data.get("version", "")

    @property
    def peer(self):
        return self._rest_data.get("peer", "")

    @property
    def exception(self):
        return self._rest_data.get("exception", "")

    @property
    def exception_message(self):
        return self._rest_data.get("exception_message", "")

    @property
    def origin_file(self):
        return self._rest_data.get("origin_file", "")

    @property
    def origin_line(self):
        """

        :return: origin line of the exception
        :rtype: Optional[int]
        """
        return int(self._rest_data["origin_line"]) if "origin_line" in self._rest_data else None

    @property
    def data_v0(self):
        d = self._rest_data
        d["node_names"] = d["node_name"]
        del d["node_name"]
        return d


class ErrorReportPage(RESTMessageResponse):
    def __init__(self, data):
        super(ErrorReportPage, self).__init__(data)

    @property
    def total(self):
        """
        Number of matching error reports across all queried nodes, ignoring limit/offset.

        :rtype: int
        """
        return self._rest_data["total"]

    @property
    def limit(self):
        return self._rest_data["limit"]

    @property
    def offset(self):
        return self._rest_data["offset"]

    @property
    def sort_by(self):
        return self._rest_data.get("sort_by")

    @property
    def sort_order(self):
        return self._rest_data.get("sort_order")

    @property
    def error_reports(self):
        """
        The error reports of this page.

        :rtype: list[ErrorReport]
        """
        return [ErrorReport(x) for x in self._rest_data.get("items", [])]


class CbtSessionVolume(RESTMessageResponse):
    def __init__(self, data):
        super(CbtSessionVolume, self).__init__(data)

    @property
    def volume_number(self):
        return self._rest_data["volume_number"]

    @property
    def device_path(self):
        """
        Read-only device of the volume on the session's node.

        :rtype: str
        """
        return self._rest_data["device_path"]

    @property
    def volume_size(self):
        """
        Readable size of the device in bytes.

        :rtype: int
        """
        return self._rest_data["volume_size"]


class CbtSession(RESTMessageResponse):
    """
    A CBT session: the CBT snapshot restored into a temporary resource that is readable on the session's node.
    """
    def __init__(self, data):
        super(CbtSession, self).__init__(data)

    @property
    def resource_name(self):
        """
        Name of the temporary resource.

        :rtype: str
        """
        return self._rest_data["resource_name"]

    @property
    def node_name(self):
        return self._rest_data["node"]

    @property
    def cbt_id(self):
        """
        Bookmark id of the snapshot, to store after a successful backup.

        :rtype: str
        """
        return self._rest_data["cbt_id"]

    @property
    def volumes(self):
        """
        :rtype: list[CbtSessionVolume]
        """
        return [CbtSessionVolume(x) for x in self._rest_data.get("volumes", [])]

    @property
    def started_at(self):
        """
        Start of the session, None if the controller does not report it (linstor-server 1.36.0-beta.1).

        :rtype: Optional[datetime]
        """
        if "started_at" in self._rest_data:
            return datetime.fromtimestamp(self._rest_data["started_at"] / 1000)
        return None

    @property
    def expires_at(self):
        """
        When the controller finishes the session on its own if it has no activity until then. Extents requests
        postpone it, as does a device of the session that is open; showing the session does not.
        None if the idle timeout (property Cbt/SessionIdleTimeout) is disabled or the controller has none.

        :rtype: Optional[datetime]
        """
        if "expires_at" in self._rest_data:
            return datetime.fromtimestamp(self._rest_data["expires_at"] / 1000)
        return None


class CbtExtent(RESTMessageResponse):
    """
    A range of a CBT snapshot volume in bytes, with the flags of ovirt-imageio's extents.
    """
    def __init__(self, data):
        super(CbtExtent, self).__init__(data)

    @property
    def start(self):
        return self._rest_data["start"]

    @property
    def length(self):
        return self._rest_data["length"]

    @property
    def dirty(self):
        """
        Changed since the previous CBT snapshot, None in zero mode.

        :rtype: Optional[bool]
        """
        return self._rest_data.get("dirty")

    @property
    def zero(self):
        """
        Never written since the volume was created.

        :rtype: bool
        """
        return self._rest_data["zero"]


class CbtExtents(RESTMessageResponse):
    """
    One page of the extents of a CBT snapshot volume, they cover the volume from the page's start offset on without
    gaps.
    """
    def __init__(self, data):
        super(CbtExtents, self).__init__(data)

    @property
    def base_cbt_id(self):
        """
        Bookmark id of the CBT snapshot the changes are relative to. Only if it is the id of the last successful
        backup, an incremental backup with these extents is complete. None in zero mode.

        :rtype: Optional[str]
        """
        return self._rest_data.get("base_cbt_id")

    @property
    def since(self):
        """
        Start time of the tracking interval as DRBD reports it, if known.

        :rtype: Optional[str]
        """
        return self._rest_data.get("since")

    @property
    def volume_size(self):
        return self._rest_data["volume_size"]

    @property
    def extents(self):
        """
        :rtype: list[CbtExtent]
        """
        # the server leaves an empty list out
        return [CbtExtent(x) for x in self._rest_data.get("extents", [])]

    @property
    def next_offset(self):
        """
        Start offset of the next page, None if this page completes the volume.

        :rtype: Optional[int]
        """
        return self._rest_data.get("next_offset")


class NodeType(object):
    CONTROLLER = apiconsts.VAL_NODE_TYPE_CTRL
    SATELLITE = apiconsts.VAL_NODE_TYPE_STLT
    COMBINED = apiconsts.VAL_NODE_TYPE_CMBD
    AUXILIARY = apiconsts.VAL_NODE_TYPE_AUX


class NetInterface(RESTMessageResponse):
    def __init__(self, rest_data):
        super(NetInterface, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data["name"]

    @property
    def address(self):
        return self._rest_data["address"]

    @property
    def stlt_port(self):
        return self._rest_data.get("satellite_port")

    @property
    def stlt_encryption_type(self):
        return self._rest_data.get("satellite_encryption_type")

    @property
    def is_active(self):
        return self._rest_data.get("is_active")

    @property
    def data_v0(self):
        return {
            "address": self.address,
            "name": self.name,
            "stlt_port": self.stlt_port,
            "stlt_encryption_type": self.stlt_encryption_type
        }


class Node(RESTMessageResponse):
    def __init__(self, rest_data):
        super(Node, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data["name"]

    @property
    def type(self):
        return self._rest_data["type"]

    @property
    def platform(self):
        return self._rest_data.get("platform", "")

    @property
    def connection_status(self):
        return self._rest_data.get(
            "connection_status",
            apiconsts.ConnectionStatus.OFFLINE.name)

    @property
    def net_interfaces(self):
        return [NetInterface(x) for x in self._rest_data.get("net_interfaces", [])]

    @property
    def storage_providers(self):
        return self._rest_data.get("storage_providers", [])

    @property
    def resource_layers(self):
        return self._rest_data.get("resource_layers", [])

    @property
    def unsupported_providers(self):
        return self._rest_data.get("unsupported_providers", {})

    @property
    def unsupported_layers(self):
        return self._rest_data.get("unsupported_layers", {})

    @property
    def props(self):
        return self._rest_data.get("props", {})

    @property
    def properties(self):
        return self._rest_data.get("props", {})

    @property
    def flags(self):
        return self._rest_data.get("flags", [])

    @property
    def eviction_timestamp(self):
        return self._rest_data.get("eviction_timestamp")

    @property
    def data_v0(self):
        d = dict(self._rest_data)
        d["props"] = [{"key": x, "value": self.props[x]} for x in self.props]
        d["connection_status"] = apiconsts.ConnectionStatus[
            self._rest_data.get("connection_status", apiconsts.ConnectionStatus.UNKNOWN.name)].value
        d["net_interfaces"] = [x.data_v0 for x in self.net_interfaces]
        return d

    def __str__(self):
        return "Node({n}, {t}, {con})".format(n=self.name, t=self.type, con=self.connection_status)


class NodeListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(NodeListResponse, self).__init__(rest_data)

    @property
    def nodes(self):
        """
        Returns a list with all nodes.

        :return: The node list.
        :rtype: list[Node]
        """
        return [Node(x) for x in self._rest_data]

    def node(self, node_name):
        """
        Returns the specified node from the nodelist.

        :param str node_name: Node name
        :return: Node object of the node, or None
        :rtype: Node
        """
        for n in self.nodes:
            if n.name == node_name:
                return n
        return None

    @property
    def data_v0(self):
        return {
            "nodes": [n.data_v0 for n in self.nodes]
        }


class NodeConnection(RESTMessageResponse):
    def __init__(self, data):
        super(NodeConnection, self).__init__(data)

    @property
    def node_a(self):
        return self._rest_data["node_a"]

    @property
    def node_b(self):
        return self._rest_data["node_b"]

    @property
    def flags(self):
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        return self._rest_data.get("props", {})

    @property
    def data_v0(self):
        d = {
            "node_name_1": self.node_a,
            "node_name_2": self.node_b
        }
        if self.flags:
            d["flags"] = self.flags
        if self.properties:
            d["props"] = [{"key": x, "value": v} for x, v in self.properties.items()]
        return d


class NodeConnectionsResponse(RESTMessageResponse):
    def __init__(self, data):
        super(NodeConnectionsResponse, self).__init__(data)

    @property
    def node_connections(self):
        return [NodeConnection(x) for x in self._rest_data]

    @property
    def data_v0(self):
        d = {}
        if self.node_connections:
            d["node_connections"] = [x.data_v0 for x in self.node_connections]
        return d


class FreeSpace(RESTMessageResponse):
    def __init__(self, rest_data):
        super(FreeSpace, self).__init__(rest_data)

    @property
    def free_capacity(self):
        return self._rest_data.get("free_capacity")

    @property
    def total_capacity(self):
        return self._rest_data.get("total_capacity")

    def __str__(self):
        return "{used}/{total} Kib used".format(
            used=self.total_capacity - self.free_capacity, total=self.total_capacity)

    @property
    def data_v0(self):
        return {
            "stor_pool_name": self._rest_data["storage_pool_name"],
            "free_capacity": self.free_capacity,
            "total_capacity": self.total_capacity
        }


class StoragePoolDriver(object):
    LVM = "LVM"
    LVMThin = "LVM_THIN"
    ZFS = "ZFS"
    ZFSThin = "ZFS_THIN"
    Diskless = "DISKLESS"
    FILE = "FILE"
    FILEThin = "FILE_THIN"
    SPDK = "SPDK"
    REMOTE_SPDK = "REMOTE_SPDK"
    STORAGE_SPACES = "STORAGE_SPACES"
    STORAGE_SPACES_THIN = "STORAGE_SPACES_THIN"
    EBS_TARGET = "EBS_TARGET"
    EBS_INIT = "EBS_INIT"

    @staticmethod
    def list():
        return [
            StoragePoolDriver.LVM,
            StoragePoolDriver.LVMThin,
            StoragePoolDriver.ZFS,
            StoragePoolDriver.ZFSThin,
            StoragePoolDriver.Diskless,
            StoragePoolDriver.FILE,
            StoragePoolDriver.FILEThin,
            StoragePoolDriver.SPDK,
            StoragePoolDriver.REMOTE_SPDK,
            StoragePoolDriver.STORAGE_SPACES,
            StoragePoolDriver.STORAGE_SPACES_THIN,
            StoragePoolDriver.EBS_TARGET,
            StoragePoolDriver.EBS_INIT
        ]

    @classmethod
    def diskless_driver(cls):
        return [
            StoragePoolDriver.Diskless,
            StoragePoolDriver.EBS_INIT
        ]

    @staticmethod
    def storage_driver_pool_to_props(storage_driver, driver_pool_name):
        if storage_driver in [StoragePoolDriver.Diskless]:
            return {}

        if not driver_pool_name:
            raise LinstorError(
                "Driver '{drv}' needs a driver pool name.".format(drv=storage_driver)
            )

        if storage_driver == StoragePoolDriver.LVM:
            return {apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP: driver_pool_name}

        if storage_driver == StoragePoolDriver.LVMThin:
            driver_pool_parts = driver_pool_name.split('/')
            if not len(driver_pool_parts) == 2:
                raise LinstorError("Pool name '{dp}' does not have format VG/LV".format(dp=driver_pool_name))
            return {
                apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP: driver_pool_parts[0],
                apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_THIN_POOL: driver_pool_parts[1]
            }

        if storage_driver == StoragePoolDriver.ZFS:
            return {apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_ZPOOL: driver_pool_name}

        if storage_driver == StoragePoolDriver.ZFSThin:
            return {apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_ZPOOLTHIN: driver_pool_name}

        if storage_driver in [
                StoragePoolDriver.FILE,
                StoragePoolDriver.FILEThin]:
            return {apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_FILE_DIRECTORY: driver_pool_name}

        if storage_driver == StoragePoolDriver.SPDK:
            return {apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP: driver_pool_name}

        if storage_driver == StoragePoolDriver.STORAGE_SPACES:
            return {
                apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_STORAGE_SPACES: driver_pool_name
            }

        if storage_driver == StoragePoolDriver.STORAGE_SPACES_THIN:
            return {
                apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_STORAGE_SPACES: driver_pool_name
            }

        raise LinstorError(
            "Unknown storage driver '{drv}', known drivers: "
            "lvm, lvmthin, zfs, diskless, spdk".format(drv=storage_driver)
        )

    @classmethod
    def storage_props_to_driver_pool(cls, storage_driver, props):
        """
        Find the storage pool value for the given storage_driver in the given props.

        :param str storage_driver: String specifying a storage driver [``Lvm``, ``LvmThin``, ``Zfs``]
        :param props: Properties to search the storage pool value.
        :return: If found the storage pool value, else ''
        :rtype: str
        """
        if apiconsts.NAMESPC_STORAGE_DRIVER + '/StorPoolName' in props:
            return props[apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_NAME]

        storage_driver_enum = storage_driver
        if storage_driver_enum == StoragePoolDriver.LVM:
            return props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP, '')

        if storage_driver_enum == StoragePoolDriver.LVMThin:
            vg = props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP, '')
            lv = props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_THIN_POOL, '')
            return "{vg}/{lv}".format(vg=vg, lv=lv)

        if storage_driver_enum == StoragePoolDriver.ZFS:
            return props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_ZPOOL, '')

        if storage_driver_enum == StoragePoolDriver.ZFSThin:
            return props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_ZPOOLTHIN, '')

        if storage_driver_enum == StoragePoolDriver.SPDK:
            return props.get(apiconsts.NAMESPC_STORAGE_DRIVER + '/' + apiconsts.KEY_STOR_POOL_VOLUME_GROUP, '')

        return ''


class StoragePool(RESTMessageResponse):
    DRIVER_KIND_MAP = {
        "DISKLESS": "DisklessDriver",
        "LVM": "LvmDriver",
        "LVM_THIN": "LvmThinDriver",
        "ZFS": "ZfsDriver",
        "ZFS_THIN": "ZfsThinDriver",
        "SPDK": "SpdkDriver"
    }

    def __init__(self, rest_data):
        super(StoragePool, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data["storage_pool_name"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def node_name(self):
        """
        Node name where the storage pool is used
        :return: node name
        :rtype: str
        """
        return self._rest_data["node_name"]

    @property
    def driver(self):
        """
        Provider kind string
        :return: provider kind string
        :rtype: str
        """
        return self.provider_kind

    @property
    def provider_kind(self):
        """
        Provider kind string
        :return: provider kind string
        :rtype: str
        """
        return self._rest_data.get("provider_kind")

    @property
    def properties(self):
        """
        Storage pool properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def static_traits(self):
        """
        Static traits.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("static_traits", {})

    @property
    def free_space(self):
        """
        Returns the free space object of the storage pool
        :return:
        :rtype: FreeSpace
        """
        if "free_capacity" in self._rest_data:
            return FreeSpace(self._rest_data)
        return None

    @property
    def free_space_mgr_name(self):
        return self._rest_data.get("free_space_mgr_name")

    def supports_snapshots(self):
        sup_snaps = self._rest_data.get("supports_snapshots")
        return self.static_traits.get("SupportsSnapshots", "false") == "true" if sup_snaps is None else sup_snaps

    def is_thin(self):
        """
        Checks if pool is thin
        :return: True if it is a thin pool
        :rtype: bool
        """
        return self.static_traits.get("Provisioning", "") == "Thin"

    def is_fat(self):
        """
        Checks if pool is fat
        :return: True if it is a fat pool
        :rtype: bool
        """
        return self.static_traits.get("Provisioning", "") == "Fat"

    def is_diskless(self):
        """
        Checks if pool is diskless
        :return: True if it is a diskless pool
        :rtype: bool
        """
        return self.provider_kind in StoragePoolDriver.diskless_driver()

    @property
    def reports(self):
        return [ApiCallResponse(x) for x in self._rest_data.get("reports", [])]

    @property
    def data_v0(self):
        d = {
            "stor_pool_uuid": self.uuid,
            "stor_pool_name": self.name,
            "node_name": self.node_name,
            "free_space_mgr_name": self.free_space_mgr_name
        }
        if self.free_space:
            d["free_space"] = self.free_space.data_v0
        d['driver'] = self.DRIVER_KIND_MAP.get(self.provider_kind, '')
        d['static_traits'] = [{"key": x, "value": v} for x, v in self.static_traits.items()]
        if self.properties:
            d["props"] = [{"key": x, "value": v} for x, v in self.properties.items()]
        return d


class StoragePoolListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(StoragePoolListResponse, self).__init__(rest_data)

    @property
    def storage_pools(self):
        """
        Returns list of storage pool objects.
        :return: list of storage pools
        :rtype: list[StoragePool]
        """
        return [StoragePool(x) for x in self._rest_data]

    @property
    def data_v0(self):
        return {
            "stor_pools": [x.data_v0 for x in self.storage_pools]
        }


class KeyValueStoresResponse(RESTMessageResponse):
    def __init__(self, data):
        super(KeyValueStoresResponse, self).__init__(data)

    def instances(self):
        """
        Returns a list of all known instances
        :return: List with all names of instances
        :rtype: list[str]
        """
        return [x['name'] for x in self._rest_data]

    def instance(self, name):
        """
        Returns a KeyValueStore object containing the specified KV instance.

        :param str name: name of the instance wanted
        :return: KeyValueStore object of the instance, if none found an empty is created
        :rtype: KeyValueStore
        """
        kv = [x for x in self._rest_data if x['name'] == name]
        kv = kv[0] if kv else {}
        return KeyValueStore(name, kv.get('props', {}))


class KeyValueStore(object):
    def __init__(self, instance_name, props):
        self._instance_name = instance_name
        self._props = props

    @property
    def properties(self):
        """
        Returns the property dictionary.

        :return: dict containing key values
        :rtype: dict[str, str]
        """
        return self._props

    def __str__(self):
        return str({"name": self._instance_name, "properties": self._props})


class DrbdVolumeDefinitionData(RESTMessageResponse):
    def __init__(self, rest_data):
        super(DrbdVolumeDefinitionData, self).__init__(rest_data)

    @property
    def resource_name_suffix(self):
        return self._rest_data["rsc_name_suffix"]

    @property
    def minor(self):
        return self._rest_data["minor_number"]

    @property
    def number(self):
        return self._rest_data["volume_number"]


class VolumeDefinition(RESTMessageResponse):
    def __init__(self, rest_data):
        super(VolumeDefinition, self).__init__(rest_data)

    @property
    def number(self):
        """
        Volume definition number

        :return: Volume definition number
        :rtype: int
        """
        return self._rest_data["volume_number"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def size(self):
        """
        Nett volume size in KiB.

        :return: Nett volume size in KiB.
        :rtype: int
        """
        return self._rest_data["size_kib"]

    @property
    def flags(self):
        """
        Resource definition flags as string list.

        :return: Resource definition flags as string list
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        """
        Resource definition properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def drbd_data(self):
        for layer in self._rest_data.get("layer_data", []):
            if layer["type"] == "DRBD" and layer.get("data"):
                return DrbdVolumeDefinitionData(layer["data"])
        return None

    @property
    def data_v0(self):
        """
        Returns compatibility output for the first machine readable format.

        :return: Dictionary with old resource definition format
        """
        v0_vlm_dfn = {
            "vlm_nr": self.number,
            "vlm_size": self.size,
            "vlm_dfn_uuid": self.uuid
        }

        if self.flags:
            v0_vlm_dfn['vlm_flags'] = self.flags

        if self.properties:
            v0_vlm_dfn['vlm_props'] = [{"key": x, "value": v} for x, v in self.properties.items()]

        drbd_data = self.drbd_data
        if drbd_data:
            v0_vlm_dfn['vlm_minor'] = drbd_data.minor

        return v0_vlm_dfn


class VolumeDefinitionResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(VolumeDefinitionResponse, self).__init__(rest_data)

    @property
    def volume_definitions(self):
        """

        :return:
        :rtype: list[VolumeDefinition]
        """
        return [VolumeDefinition(x) for x in self._rest_data]

    @property
    def rest_data(self):
        return self._rest_data


class DrbdLayer(RESTMessageResponse):
    def __init__(self, rest_data):
        super(DrbdLayer, self).__init__(rest_data)

    @property
    def port(self):  # deprecated - use DrbdResource's tcp_port instead!
        return self._rest_data.get("port", None)

    @property
    def secret(self):
        return self._rest_data["secret"]

    @property
    def peer_slots(self):
        return self._rest_data["peer_slots"]


class ResourceDfnLayerData(RESTMessageResponse):
    def __init__(self, data):
        super(ResourceDfnLayerData, self).__init__(data)

    @property
    def type(self):
        return self._rest_data["type"]

    @property
    def drbd_resource(self):
        """
        Gets the DRBD resource layer data if layer data is DRBD, otherwise None.

        :return: None if it isn't a drbd resource, otherwise the DrbdResource object
        :rtype: Optional[DrbdLayer]
        """
        if self.type == "DRBD":
            return DrbdLayer(self._rest_data["data"])
        return None


class ResourceDefinition(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ResourceDefinition, self).__init__(rest_data)

    @property
    def name(self):
        """
        Resource definition name.

        :return: Resource definition name
        :rtype: str
        """
        return self._rest_data["name"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def external_name(self):
        """
        Returns the external name of the resource
        :return:
        :rtype: str
        """
        return self._rest_data.get("external_name", "")

    @property
    def flags(self):
        """
        Resource definition flags as string list.

        :return: Resource definition flags as string list
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        """
        Resource definition properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def layer_data(self):
        return [ResourceDfnLayerData(x) for x in self._rest_data.get("layer_data", [])]

    @property
    def drbd_data(self):
        for layer in self._rest_data.get("layer_data", []):
            if layer["type"] == "DRBD" and layer.get("data"):
                return DrbdLayer(layer["data"])
        return None

    @property
    def volume_definitions(self):
        """
        List of all volume definitions

        :return:
        :rtype: list[VolumeDefinition]
        """
        return [VolumeDefinition(x) for x in self._rest_data.get("volume_definitions", [])]

    @property
    def resource_group_name(self):
        """
        Returns the resource group name linked to the resource.

        :return: Name of the resource group this resource belongs too.
        :rtype: str
        """
        return self._rest_data.get("resource_group_name", "")


class ResourceDefinitionResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ResourceDefinitionResponse, self).__init__(rest_data)

    @property
    def resource_definitions(self):
        """
        List of resource definitions
        :return: List of resource definitions
        :rtype: list[ResourceDefinition]
        """
        return [ResourceDefinition(x) for x in self._rest_data]

    @property
    def data_v0(self):
        """
        Returns compatibility output for the first machine readable format.

        :return: Dictionary with old resource definition format
        """
        rsc_dfns = []
        for rsc_dfn in self.resource_definitions:
            v0_rsc_dfn = {
                "rsc_name": rsc_dfn.name,
                "rsc_dfn_uuid": rsc_dfn.uuid,
                "vlm_dfns": [x.data_v0 for x in rsc_dfn.volume_definitions]
            }

            if rsc_dfn.flags:
                v0_rsc_dfn['rsc_dfn_flags'] = rsc_dfn.flags
            if rsc_dfn.properties:
                v0_rsc_dfn["rsc_dfn_props"] = [{"key": x, "value": v} for x, v in rsc_dfn.properties.items()]

            drbd_data = rsc_dfn.drbd_data
            if drbd_data:
                v0_rsc_dfn['rsc_dfn_port'] = drbd_data.port
                v0_rsc_dfn['rsc_dfn_secret'] = drbd_data.secret

            rsc_dfns.append(v0_rsc_dfn)
        return {
            "rsc_dfns": rsc_dfns
        }


class SelectFilter(RESTMessageResponse):
    def __init__(self, rest_data):
        super(SelectFilter, self).__init__(rest_data)

    @property
    def place_count(self):
        return self._rest_data.get("place_count")

    @property
    def diskless_on_remaining(self):
        return self._rest_data.get("diskless_on_remaining", False)

    @property
    def storage_pool(self):
        return self._rest_data.get("storage_pool")

    @property
    def storage_pool_list(self):
        """
        Returns the list of storage pools used
        :return: storage pool list
        :rtype: List[str]
        """
        return self._rest_data.get("storage_pool_list", [self.storage_pool] if self.storage_pool else [])

    @property
    def storage_pool_diskless_list(self):
        """
        Returns the list of diskless storage pools used for diskless resources (e.g. tiebreakers)
        :return: diskless storage pool list
        :rtype: List[str]
        """
        return self._rest_data.get("storage_pool_diskless_list", [])

    @property
    def node_name_list(self):
        """
        Returns the list of nodes the resources are restricted to
        :return: node name list
        :rtype: List[str]
        """
        return self._rest_data.get("node_name_list", [])

    @property
    def not_place_with_rsc(self):
        return self._rest_data.get("not_place_with_rsc")

    @property
    def not_place_with_rsc_regex(self):
        return self._rest_data.get("not_place_with_rsc_regex")

    @property
    def replicas_on_same(self):
        return self._rest_data.get("replicas_on_same")

    @property
    def replicas_on_different(self):
        return self._rest_data.get("replicas_on_different")

    @property
    def x_replicas_on_different(self):
        return self._rest_data.get("x_replicas_on_different_map")

    @property
    def layer_stack(self):
        return self._rest_data.get("layer_stack")

    @property
    def provider_list(self):
        return self._rest_data.get("provider_list")

    def __str__(self):
        fields = []
        if self.place_count:
            fields.append("PlaceCount: " + str(self.place_count))

        if self.storage_pool or self.storage_pool_list:
            fields.append("StoragePool(s): " + ", ".join(self.storage_pool_list))

        if self.storage_pool_diskless_list:
            fields.append("DisklessStoragePool(s): " + ", ".join(self.storage_pool_diskless_list))

        if self.node_name_list:
            fields.append("Nodes: " + ", ".join(self.node_name_list))

        if "diskless_on_remaining" in self._rest_data:
            fields.append("DisklessOnRemaining: " + str(self.diskless_on_remaining))

        if self.not_place_with_rsc:
            fields.append("NotPlaceWithRsc: " + str(self.not_place_with_rsc))

        if self.not_place_with_rsc_regex:
            fields.append("NotPlaceWithRscRegex: " + str(self.not_place_with_rsc_regex))

        if self.replicas_on_same:
            fields.append("ReplicasOnSame: " + str(self.replicas_on_same))

        if self.replicas_on_different:
            fields.append("ReplicasOnDifferent: " + str(self.replicas_on_different))

        if self.x_replicas_on_different:
            fields.append("XReplicasOnDifferent: " + str(self.x_replicas_on_different))

        if self.layer_stack:
            fields.append("LayerStack: " + str(self.layer_stack))

        if self.provider_list:
            fields.append("ProviderList: " + str(self.provider_list))
        return "\n".join(fields)


class ResourceGroup(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ResourceGroup, self).__init__(rest_data)

    @property
    def name(self):
        """
        Resource group name.

        :return: Resource group name
        :rtype: str
        """
        return self._rest_data["name"]

    @property
    def description(self):
        """
        Resource group description.

        :return: Group description
        :rtype: str
        """
        return self._rest_data.get("description", "")

    @property
    def properties(self):
        """
        Resource group properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def select_filter(self):
        """
        Returns the select filter for the resource group.

        :return: Select filter class
        :rtype: SelectFilter
        """
        return SelectFilter(self._rest_data.get("select_filter", {}))


class ResourceGroupResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ResourceGroupResponse, self).__init__(rest_data)

    @property
    def resource_groups(self):
        """
        List of resource groups
        :return: List of resource groups
        :rtype: list[ResourceGroup]
        """
        return [ResourceGroup(x) for x in self._rest_data]


class VolumeGroup(RESTMessageResponse):
    def __init__(self, rest_data):
        super(VolumeGroup, self).__init__(rest_data)

    @property
    def number(self):
        """
        Volume number

        :return: volume number
        :rtype: int
        """
        return self._rest_data["volume_number"]

    @property
    def properties(self):
        """
        Volume group properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def flags(self):
        """
        Volume group flags.

        :return: Flags list
        :rtype:  list[str]
        """
        return self._rest_data.get("flags", [])


class VolumeGroupResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(VolumeGroupResponse, self).__init__(rest_data)

    @property
    def volume_groups(self):
        """
        List of volume groups
        :return: List of volume groups
        :rtype: list[VolumeGroup]
        """
        return [VolumeGroup(x) for x in self._rest_data]


class ReplicationState(RESTMessageResponse):
    def __init__(self, data):
        super(ReplicationState, self).__init__(data)

    @property
    def replication_state(self):
        """
        :return: String describing the drbd replication state
        :rtype: str
        """
        return self._rest_data.get("replication_state", "")

    @property
    def done_percentage(self):
        """
        :return: decimal percentage of current verify/sync operation on drbd
        :rtype: Optional[float]
        """
        return self._rest_data.get("done_percentage")


class VolumeState(RESTMessageResponse):
    def __init__(self, data):
        super(VolumeState, self).__init__(data)

    @property
    def number(self):
        """
        Volume number index
        :return: Volume number index
        :rtype: int
        """
        return self._rest_data["vlm_nr"]

    @property
    def disk_state(self):
        """
        :return: String describing the disk state
        :rtype: str
        """
        return self._rest_data.get("disk_state")

    @property
    def replication_states(self):
        """
        :return: dict with peers and their replication states
        :rtype: dict[str, ReplicationState]
        """
        return {k: ReplicationState(v) for k, v in self._rest_data.get("replication_states", {}).items()}

    @property
    def data_v0(self):
        return {
            "vlm_nr": self.number,
            "disk_state": self.disk_state
        }


class ResourceState(RESTMessageResponse):
    def __init__(self, data):
        super(ResourceState, self).__init__(data)

    @property
    def name(self):
        return self._rest_data["rsc_name"]

    @property
    def rsc_name(self):
        return self.name

    @property
    def node_name(self):
        return self._rest_data["node_name"]

    @property
    def in_use(self):
        """
        Indicates if a resource is in use, for a drbd resource this means primary.
        Other types might be unknown/None
        :return: bool or None
        """
        return self._rest_data.get("in_use")

    @property
    def open(self):
        """
        Indicates if a DRBD device of the resource is open, also if it is only opened read-only while Secondary.
        None if unknown (not a DRBD resource, or the controller or DRBD does not report it)
        :return: bool or None
        """
        return self._rest_data.get("open")

    @property
    def volume_states(self):
        """
        Returns volume states
        :return: volume states list
        :rtype: list[VolumeState]
        """
        return [VolumeState(x) for x in self._rest_data.get("vlm_states", [])]

    @property
    def data_v0(self):
        d = {
            "rsc_name": self.name,
            "node_name": self.node_name
        }

        if self.in_use is not None:
            d["in_use"] = self.in_use

        if self.open is not None:
            d["open"] = self.open

        if self.volume_states:
            d["vlm_states"] = [x.data_v0 for x in self.volume_states]
        return d


class DrbdConnection(RESTMessageResponse):
    def __init__(self, rest_data):
        super(DrbdConnection, self).__init__(rest_data)

    @property
    def connected(self):
        return self._rest_data["connected"]

    @property
    def message(self):
        return self._rest_data.get("message")


class DrbdResource(RESTMessageResponse):
    def __init__(self, data):
        super(DrbdResource, self).__init__(data)

    @property
    def node_id(self):
        """
        Get DRBD node id
        :return: node id
        :rtype: int
        """
        return self._rest_data.get("node_id")

    @property
    def peer_slots(self):
        """
        Get DRBD peer slots
        :return: peer slot count
        :rtype: int
        """
        return self._rest_data.get("peer_slots")

    @property
    def al_stripes(self):
        """
        Get DRBD activity log stripes
        :return: al_stripes
        :rtype: int
        """
        return self._rest_data.get("al_stripes")

    @property
    def al_size(self):
        """
        Get DRBD activity log size
        :return: al size
        :rtype: int
        """
        return self._rest_data.get("al_size")

    @property
    def connections(self):
        """
        Connections dict of this DRBD Resource.

        :return: A node to DrbdConnection dict
        :rtype: dict[str, DrbdConnection]
        """
        return {k: DrbdConnection(v) for k, v in self._rest_data.get("connections", {}).items()}

    @property
    def tcp_ports(self):
        """
        Ports used by this DRBD Resource.

        :return: A list of integers
        :rtype: list[int]
        """
        return self._rest_data.get("tcp_ports", [])

    @property
    def flags(self):
        """
        Flags on the DRBD Resource.

        :return: A list of flags (as strings)
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    # TODO other fields


class ResourceLayerData(RESTMessageResponse):
    def __init__(self, data):
        super(ResourceLayerData, self).__init__(data)

    @property
    def name_suffix(self):
        return self._rest_data["rsc_name_suffix"]

    @property
    def children(self):
        """
        Return resource layer list children.
        :return: List of resource layer data children
        :rtype: list[ResourceLayerData]
        """
        return [ResourceLayerData(x) for x in self._rest_data.get('children', [])]

    @property
    def layer_stack(self):
        """
        Returns a layer list, from top to bottom
        :return:
        :rtype: list[str]
        """
        layers = [self.type]

        def child_types(childs):
            for subchild in childs:
                layers.append(subchild.type)
                child_types(subchild.children)
        child_types(self.children)
        return layers

    @property
    def type(self):
        return self._rest_data["type"]

    @property
    def drbd_resource(self):
        """
        Gets the DRBD resource layer data if layer data is DRBD, otherwise None.

        :return: None if it isn't a drbd resource, otherwise the DrbdResource object
        :rtype: Optional[DrbdResource]
        """
        if self.type == "DRBD":
            return DrbdResource(self._rest_data["drbd"])
        return None

    # TODO other layer objects


class VolumeLayerData(RESTMessageResponse):
    def __init__(self, data):
        super(VolumeLayerData, self).__init__(data)

    @property
    def layer_type(self):
        """
        Returns the name of the layer type.
        :return: Name of the layer type
        :rtype: str
        """
        return self._rest_data['type']


class DrbdVolumeDefinition(RESTMessageResponse):
    def __init__(self, data):
        super(DrbdVolumeDefinition, self).__init__(data)

    @property
    def number(self):
        return self._rest_data["volume_number"]

    @property
    def minor(self):
        return self._rest_data["minor_number"]

    @property
    def resource_name_suffix(self):
        return self._rest_data["resource_name_suffix"]


class DrbdVolumeData(VolumeLayerData):
    def __init__(self, data):
        super(DrbdVolumeData, self).__init__(data)

    @property
    def drbd_volume_definition(self):
        return DrbdVolumeDefinition(self._rest_data["drbd_volume_definition"])

    @property
    def device_path(self):
        return self._rest_data["device_path"]

    @property
    def backing_device(self):
        return self._rest_data.get("backing_device")

    @property
    def meta_disk(self):
        return self._rest_data.get('meta_disk', "")

    @property
    def allocated_size(self):
        return self._rest_data["allocated_size_kib"]

    @property
    def usable_size(self):
        return self._rest_data["usable_size_kib"]


class StorageVolumeData(VolumeLayerData):
    def __init__(self, data):
        super(StorageVolumeData, self).__init__(data)


class LUKSVolumeData(VolumeLayerData):
    def __init__(self, data):
        super(LUKSVolumeData, self).__init__(data)

    @property
    def corrupted_key(self):
        return self._rest_data.get("corrupted_key", False)


class Volume(RESTMessageResponse):
    def __init__(self, data):
        super(Volume, self).__init__(data)

    @property
    def number(self):
        return self._rest_data["volume_number"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def storage_pool_name(self):
        return self._rest_data.get("storage_pool_name")

    @property
    def storage_pool_driver_name(self):
        return self._rest_data["provider_kind"]

    @property
    def device_path(self):
        return self._rest_data.get("device_path")

    @property
    def definition_size(self):
        """
        Size of the volume definition in KiB, the size the volume is supposed to have.

        :return: Size of the volume definition in KiB, None if the controller is older than linstor-server 1.36.0
        :rtype: Optional[int]
        """
        return self._rest_data.get("definition_size_kib")

    @property
    def allocated_size(self):
        return self._rest_data.get('allocated_size_kib')

    @property
    def usable_size(self):
        """
        Size of the device of the volume in KiB, as reported by the satellite.

        Controllers older than linstor-server 1.36.0 do not return it for the volume itself, the usable size of the DRBD
        layer is used for them.

        :return: Usable size in KiB, None if it is not known
        :rtype: Optional[int]
        """
        usable_size = self._rest_data.get("usable_size_kib")
        if usable_size is None and self.drbd_data:
            usable_size = self.drbd_data.usable_size
        return usable_size

    @property
    def flags(self):
        """
        Volume flags as string list.

        :return: Resource definition flags as string list
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        """
        Volume properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def layer_data(self):
        ret = []
        for entry in self._rest_data.get("layer_data_list", []):
            if entry["type"] == "DRBD":
                ret.append(DrbdVolumeData(entry["data"]))
            elif entry["type"] == "STORAGE":
                ret.append(StorageVolumeData(entry["data"]))
            elif entry["type"] == "LUKS":
                ret.append(LUKSVolumeData(entry["data"]))
        return ret

    def _get_layer_by_type(self, layer_type):
        for layer in self.layer_data:
            if type(layer) is layer_type:
                return layer
        return None

    @property
    def drbd_data(self):
        return self._get_layer_by_type(DrbdVolumeData)

    @property
    def storage_data(self):
        return self._get_layer_by_type(StorageVolumeData)

    @property
    def luks_data(self):
        return self._get_layer_by_type(LUKSVolumeData)

    @property
    def state(self):
        return VolumeState(self._rest_data.get("state", {}))

    @property
    def reports(self):
        return [ApiCallResponse(x) for x in self._rest_data.get("reports", [])]

    @property
    def data_v0(self):
        d = {
            "stor_pool_name": self.storage_pool_name,
            "vlm_nr": self.number,
            "vlm_uuid": self.uuid,
            "device_path": self.device_path
        }

        drbd_data = self.drbd_data
        if drbd_data is not None:
            d['vlm_minor_nr'] = drbd_data.drbd_volume_definition.minor
            if drbd_data.backing_device:
                d['backing_disk'] = drbd_data.backing_device
            d['meta_disk'] = drbd_data.meta_disk
            if drbd_data.allocated_size:
                d['allocated'] = self.allocated_size

        return d


class VolumeResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(VolumeResponse, self).__init__(rest_data)

    @property
    def volumes(self):
        """
        Resource volumes.
        :return: Resource volumes
        :rtype: list[Volume]
        """
        return list([Volume(x) for x in self._rest_data])


class Resource(RESTMessageResponse):
    def __init__(self, rest_data):
        super(Resource, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data["name"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def node_name(self):
        return self._rest_data["node_name"]

    @property
    def volumes(self):
        """
        Resource volumes.
        :return: Resource volumes
        :rtype: list[Volume]
        """
        return list([Volume(x) for x in self._rest_data.get("volumes", [])])

    @property
    def flags(self):
        """
        Resource flags as string list.

        :return: Resource definition flags as string list
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        """
        Resource properties.

        :return: Property map
        :rtype: dict[str, str]
        """
        return self._rest_data.get("props", {})

    @property
    def effective_properties(self):
        """
        Resource effective_properties.

        :return: Effective properties
        :rtype: dict[str, EffectiveProp]
        """
        return {key: EffectiveProp(value) for key, value in self._rest_data.get("effective_props", {}).items()}

    @property
    def layer_data(self):
        """
        Return resource layer object
        :return:
        :rtype: ResourceLayerData
        """
        if "layer_object" in self._rest_data:
            return ResourceLayerData(self._rest_data["layer_object"])
        return None

    @property
    def create_datetime(self):
        """

        :return: Creation datetime of this resource
        :rtype: Optional[datetime]
        """
        if "create_timestamp" in self._rest_data:
            return datetime.fromtimestamp(self._rest_data["create_timestamp"] / 1000)
        return None

    @property
    def data_v0(self):
        return {
            "name": self.name,
            "uuid": self.uuid,
            "node_name": self.node_name,
            "rsc_flags": self.flags,
            "props": [{"key": x, "value": v} for x, v in self.properties.items()],
            "vlms": [x.data_v0 for x in self.volumes]
        }


class ResourceResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ResourceResponse, self).__init__(rest_data)

    @property
    def resources(self):
        """
        Return resource list from controller.
        :return: List of resources
        :rtype: list[Resource]
        """
        return list(Resource(x) for x in self._rest_data)

    @property
    def nodes(self):
        """
        List of node names, the resource is deployed
        :return:
        :rtype: list[str]
        """
        return [x["node_name"] for x in self._rest_data]

    @property
    def resource_states(self):
        """

        :return:
        :rtype: list[ResourceState]
        """
        return [ResourceState({
            "rsc_name": x["name"],
            "node_name": x["node_name"],
            "in_use": x.get("state", {}).get("in_use"),
            "open": x.get("state", {}).get("open"),
            "vlm_states": [{
                "vlm_nr": y["volume_number"],
                "disk_state": y.get("state", {}).get("disk_state"),
                "replication_state": y.get("state", {}).get("replication_state"),
                "done_percentage": y.get("state", {}).get("done_percentage"),
            } for y in x.get("volumes", [])]
        }) for x in self._rest_data]

    @property
    def data_v0(self):
        """
        Returns compatibility output for the first machine readable format.

        :return: Dictionary with old resource definition format
        """
        return {
            "resource_states": [x.data_v0 for x in self.resource_states],
            "resources": [x.data_v0 for x in self.resources]
        }


class ResourceConnection(RESTMessageResponse):
    def __init__(self, data):
        super(ResourceConnection, self).__init__(data)

    @property
    def node_a(self):
        return self._rest_data["node_a"]

    @property
    def node_b(self):
        return self._rest_data["node_b"]

    @property
    def flags(self):
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        return self._rest_data.get("props", {})

    @property
    def port(self):
        return self._rest_data.get("port")

    @property
    def data_v0(self):
        d = {
            "node_name_1": self.node_a,
            "node_name_2": self.node_b
        }
        if self.flags:
            d["flags"] = self.flags
        if self.properties:
            d["props"] = [{"key": x, "value": v} for x, v in self.properties.items()]
        if self.port is not None:
            d["port"] = self.port
        return d


class ResourceConnectionsResponse(RESTMessageResponse):
    def __init__(self, data):
        super(ResourceConnectionsResponse, self).__init__(data)

    @property
    def resource_connections(self):
        return [ResourceConnection(x) for x in self._rest_data]

    @property
    def data_v0(self):
        d = {}
        if self.resource_connections:
            d["rsc_connections"] = [x.data_v0 for x in self.resource_connections]
        return d


class SnapshotVolumeDefinition(RESTMessageResponse):
    def __init__(self, data):
        super(SnapshotVolumeDefinition, self).__init__(data)

    @property
    def number(self):
        return self._rest_data["volume_number"]

    @property
    def size(self):
        return self._rest_data["size_kib"]

    @property
    def data_v0(self):
        return {
            "vlm_nr": self.number,
            "vlm_size": self.size
        }


class Snapshot(RESTMessageResponse):
    def __init__(self, data):
        super(Snapshot, self).__init__(data)

    @property
    def name(self):
        return self._rest_data.get("snapshot_name")

    @property
    def node_name(self):
        return self._rest_data.get("node_name")

    @property
    def flags(self):
        """
        Resource flags as string list.

        :return: Resource definition flags as string list
        :rtype: list[str]
        """
        return self._rest_data.get("flags", [])

    @property
    def create_datetime(self):
        """

        :return: Creation datetime of this resource
        :rtype: Optional[datetime]
        """
        if "create_timestamp" in self._rest_data:
            return datetime.fromtimestamp(self._rest_data["create_timestamp"] / 1000)
        return None

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def snapshot_volumes(self):
        return [SnapshotVolume(x) for x in self._rest_data.get("snapshot_volumes", [])]


class SnapshotVolume(RESTMessageResponse):
    def __init__(self, data):
        super(SnapshotVolume, self).__init__(data)

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def vlm_nr(self):
        return self._rest_data.get("vlm_nr")

    @property
    def state(self):
        return self._rest_data.get("state")

    @property
    def properties(self):
        return self._rest_data.get("props", {})


class SnapshotDefinition(RESTMessageResponse):
    def __init__(self, data):
        super(SnapshotDefinition, self).__init__(data)

    @property
    def name(self):
        return self._rest_data["name"]

    @property
    def uuid(self):
        return self._rest_data.get("uuid")

    @property
    def snapshot_name(self):
        return self.name

    @property
    def resource_name(self):
        return self._rest_data["resource_name"]

    @property
    def rsc_name(self):
        return self.resource_name

    @property
    def nodes(self):
        """
        Node name list this snapshot is deployed.
        :return:
        :rtype: list[str]
        """
        return self._rest_data.get("nodes", [])

    @property
    def flags(self):
        return self._rest_data.get("flags", [])

    @property
    def properties(self):
        return self._rest_data.get("props", {})

    @property
    def snapshot_volume_definitions(self):
        return [SnapshotVolumeDefinition(x) for x in self._rest_data.get("volume_definitions", [])]

    @property
    def snapshots(self):
        return [Snapshot(x) for x in self._rest_data.get("snapshots", [])]

    @property
    def data_v0(self):
        return {
            "rsc_name": self.resource_name,
            "snapshot_name": self.snapshot_name,
            "uuid": self.uuid,
            "snapshot_dfn_flags": self.flags,
            "snapshots": [{"node_name": n} for n in self.nodes],
            "snapshot_vlm_dfns": [x.data_v0 for x in self.snapshot_volume_definitions]
        }


class SnapshotResponse(RESTMessageResponse):
    def __init__(self, data):
        super(SnapshotResponse, self).__init__(data)

    @property
    def snapshots(self):
        """
        Returns snapshot list
        :return:
        :rtype: list[SnapshotDefinition]
        """
        return [SnapshotDefinition(x) for x in self._rest_data]

    @property
    def data_v0(self):
        d = {}
        if self.snapshots:
            d["snapshot_dfns"] = [x.data_v0 for x in self.snapshots]
        return d


class ControllerProperties(RESTMessageResponse):
    def __init__(self, data):
        super(ControllerProperties, self).__init__(data)

    @property
    def properties(self):
        return self._rest_data


class StoragePoolDefinition(RESTMessageResponse):
    def __init__(self, data):
        super(StoragePoolDefinition, self).__init__(data)

    @property
    def name(self):
        return self._rest_data["storage_pool_name"]

    @property
    def properties(self):
        return self._rest_data.get("props", {})

    @property
    def data_v0(self):
        d = {
            "stor_pool_name": self.name
        }

        if self.properties:
            d["props"] = [{"key": x, "value": v} for x, v in self.properties.items()]

        return d


class StoragePoolDefinitionResponse(RESTMessageResponse):
    def __init__(self, data):
        super(StoragePoolDefinitionResponse, self).__init__(data)

    @property
    def storage_pool_definitions(self):
        return [StoragePoolDefinition(x) for x in self._rest_data]

    @property
    def data_v0(self):
        d = {}
        if self.storage_pool_definitions:
            d["stor_pool_dfns"] = [x.data_v0 for x in self.storage_pool_definitions]
        return d


class Candidate(RESTMessageResponse):
    def __init__(self, data):
        super(Candidate, self).__init__(data)

    @property
    def max_volume_size(self):
        return self._rest_data["max_volume_size_kib"]

    @property
    def storage_pool(self):
        return self._rest_data["storage_pool"]

    @property
    def node_names(self):
        return self._rest_data.get("node_names", [])

    @property
    def all_thin(self):
        return self._rest_data["all_thin"]


class MaxVolumeSizeResponse(RESTMessageResponse):
    def __init__(self, data):
        super(MaxVolumeSizeResponse, self).__init__(data)

    @property
    def candidates(self):
        """

        :return:
        :rtype: list[Candidates]
        """
        return [Candidate(x) for x in self._rest_data.get("candidates", [])]

    @property
    def default_max_oversubscription_ratio(self):
        return self._rest_data["default_max_oversubscription_ratio"]


class ControllerVersion(RESTMessageResponse):
    def __init__(self, data):
        super(ControllerVersion, self).__init__(data)

    @property
    def version(self):
        return self._rest_data["version"]

    @property
    def git_hash(self):
        return self._rest_data.get("git_hash")

    @property
    def build_time(self):
        return self._rest_data["build_time"]

    @property
    def rest_api_version(self):
        return self._rest_data.get("rest_api_version", "1.0.0")

    @property
    def host_name(self):
        """
        Host name of the machine the controller runs on. None if the controller does not report it
        (server REST API < 1.30.0).

        :rtype: Optional[str]
        """
        return self._rest_data.get("host_name")


class NodeStorageEntry(RESTMessageResponse):
    def __init__(self, data):
        super(NodeStorageEntry, self).__init__(data)

    @property
    def device(self):
        return self._rest_data["device"]

    @property
    def model(self):
        return self._rest_data.get("model")

    @property
    def serial(self):
        return self._rest_data.get("serial")

    @property
    def wwn(self):
        return self._rest_data.get("wwn")


class PhysicalDevice(RESTMessageResponse):
    def __init__(self, data):
        super(PhysicalDevice, self).__init__(data)

    @property
    def size(self):
        return self._rest_data["size"]

    @property
    def rotational(self):
        return self._rest_data["rotational"]

    @property
    def nodes(self):
        """
        Returns a node map
        :return:
        :rtype: Dict[str, List[NodeStorageEntry]]
        """
        return {key: [NodeStorageEntry(x) for x in value] for key, value in self._rest_data.get("nodes", {}).items()}


class PhysicalStorageList(RESTMessageResponse):
    def __init__(self, data):
        super(PhysicalStorageList, self).__init__(data)

    @property
    def physical_devices(self):
        return [PhysicalDevice(x) for x in self._rest_data]


class SpaceReport(RESTMessageResponse):
    def __init__(self, data):
        super(SpaceReport, self).__init__(data)

    @property
    def report(self):
        return self._rest_data["reportText"]


class CloneStarted(RESTMessageResponse):
    def __init__(self, rest_data):
        super(CloneStarted, self).__init__(rest_data)

    @property
    def location(self):
        """
        API path for further status updates.
        :return: e.g. "/v1/resource-definitions/testrsc/clone/clonersc"
        :rtype: str
        """
        return self._rest_data["location"]

    @property
    def source_name(self):
        """
        Name of the source resource.

        :return:
        :rtype: str
        """
        return self._rest_data["source_name"]

    @property
    def clone_name(self):
        """
        Name of the cloned resource.

        :return:
        :rtype: str
        """
        return self._rest_data["clone_name"]

    @property
    def messages(self):
        """

        :return:
        :rtype: list[ApiCallResponse]
        """
        return [ApiCallResponse(x) for x in self._rest_data.get("messages", [])]


class CloneStatus(RESTMessageResponse):
    def __init__(self, rest_data):
        super(CloneStatus, self).__init__(rest_data)

    @property
    def status(self):
        """
        Current status of the clone operation.

        :return:
        :rtype: apiconsts.CloneStatus
        """
        return apiconsts.CloneStatus(self._rest_data["status"])


class SyncStatus(RESTMessageResponse):
    def __init__(self, rest_data):
        super(SyncStatus, self).__init__(rest_data)

    @property
    def synced_on_all(self):
        """
        Current sync status of the resource definition.

        :return: True if resource is ready to be e.g. resized
        :rtype: bool
        """
        return self._rest_data["synced_on_all"]


class S3Remote(RESTMessageResponse):
    def __init__(self, rest_data):
        super(S3Remote, self).__init__(rest_data)

    @property
    def remote_name(self):
        return self._rest_data["remote_name"]

    @property
    def endpoint(self):
        return self._rest_data["endpoint"]

    @property
    def bucket(self):
        return self._rest_data["bucket"]

    @property
    def region(self):
        return self._rest_data["region"]

    @property
    def access_key(self):
        return self._rest_data.get("access_key")

    @property
    def secret_key(self):
        return self._rest_data.get("secret_key")


class LinstorRemote(RESTMessageResponse):
    def __init__(self, rest_data):
        super(LinstorRemote, self).__init__(rest_data)

    @property
    def remote_name(self):
        return self._rest_data["remote_name"]

    @property
    def url(self):
        return self._rest_data["url"]

    @property
    def passphrase(self):
        return self._rest_data.get("passphrase")


class EbsRemote(RESTMessageResponse):
    def __init__(self, rest_data):
        super(EbsRemote, self).__init__(rest_data)

    @property
    def remote_name(self):
        return self._rest_data["remote_name"]

    @property
    def endpoint(self):
        return self._rest_data["endpoint"]

    @property
    def region(self):
        return self._rest_data.get("region")

    @property
    def availability_zone(self):
        return self._rest_data.get("availability_zone")


class RemoteListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(RemoteListResponse, self).__init__(rest_data)

    @property
    def s3_remotes(self):
        """

        :return:
        :rtype: list[S3Remote]
        """
        return [S3Remote(x) for x in self._rest_data.get("s3_remotes", [])]

    @property
    def linstor_remotes(self):
        """

        :return:
        :rtype: list[LinstorRemote]
        """
        return [LinstorRemote(x) for x in self._rest_data.get("linstor_remotes", [])]

    @property
    def ebs_remotes(self):
        """

        :return:
        :rtype: list[EbsRemote]
        """
        return [EbsRemote(x) for x in self._rest_data.get("ebs_remotes", [])]


class Backup(RESTMessageResponse):
    def __init__(self, rest_data):
        super(Backup, self).__init__(rest_data)

    @property
    def id(self):
        return self._rest_data.get("id")

    @property
    def start_time(self):
        return self._rest_data.get("start_time")

    @property
    def start_timestamp(self):
        return self._rest_data.get("start_timestamp")

    @property
    def finished_time(self):
        return self._rest_data.get("finished_time")

    @property
    def finished_timestamp(self):
        return self._rest_data.get("finished_timestamp")

    @property
    def origin_rsc_name(self):
        return self._rest_data.get("origin_rsc")

    @property
    def origin_snap_name(self):
        return self._rest_data.get("origin_snap")

    @property
    def based_on(self):
        return self._rest_data.get("based_on_id")

    @property
    def success(self):
        return self._rest_data.get("success")

    @property
    def shipping(self):
        return self._rest_data.get("shipping")

    @property
    def restorable(self):
        return self._rest_data.get("restorable")


class BackupOther(RESTMessageResponse):
    def __init__(self, rest_data):
        super(BackupOther, self).__init__(rest_data)

    @property
    def files(self):
        """
        Backup file list
        :return:
        :rtype: list[str]
        """
        return self._rest_data.get("files", [])


class BackupListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(BackupListResponse, self).__init__(rest_data)

    @property
    def linstor(self):
        """
        :return:
        :rtype: list[Backup]
        """
        return [Backup(v) for k, v in self._rest_data.get("linstor", {}).items()]

    @property
    def other(self):
        """
        :return:
        :rtype: list[BackupOther]
        """
        return BackupOther(self._rest_data.get("other", {}))


class BackupInfoResponse(RESTMessageResponse):

    def __init__(self, rest_data):
        super(BackupInfoResponse, self).__init__(rest_data)

    @property
    def rsc(self):
        return self._rest_data.get("rsc")

    @property
    def full(self):
        return self._rest_data.get("full")

    @property
    def snap(self):
        return self._rest_data.get("snap")

    @property
    def latest(self):
        return self._rest_data.get("latest")

    @property
    def count(self):
        return self._rest_data.get("count")

    @property
    def dl_size(self):
        return self._rest_data.get("dl_size_kib")

    @property
    def alloc_size(self):
        return self._rest_data.get("alloc_size_kib")

    @property
    def storpools(self):
        """
        :return:
        :rtype: list[BackupInfoStorPool]
        """
        return [BackupInfoStorPool(v) for v in self._rest_data.get("storpools", [])]


class BackupInfoStorPool(RESTMessageResponse):

    def __init__(self, rest_data):
        super(BackupInfoStorPool, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data.get("name")

    @property
    def provider_kind(self):
        return self._rest_data.get("provider_kind")

    @property
    def target_name(self):
        return self._rest_data.get("target_name")

    @property
    def remaining_space(self):
        return self._rest_data.get("remaining_space_kib")

    @property
    def volumes(self):
        """
        :return:
        :rtype: list[BackupInfoStorPoolVolume]
        """
        return [BackupInfoStorPoolVolume(v) for v in self._rest_data.get("vlms", [])]


class BackupInfoStorPoolVolume(RESTMessageResponse):

    def __init__(self, rest_data):
        super(BackupInfoStorPoolVolume, self).__init__(rest_data)

    @property
    def name(self):
        return self._rest_data.get("name")

    @property
    def layer_type(self):
        return self._rest_data.get("layer_type")

    @property
    def dl_size(self):
        return self._rest_data.get("dl_size_kib")

    @property
    def alloc_size(self):
        return self._rest_data.get("alloc_size_kib")

    @property
    def usable_size(self):
        return self._rest_data.get("usable_size_kib")


class BackupQueues(RESTMessageResponse):
    def __init__(self, rest_data):
        super(BackupQueues, self).__init__(rest_data)

    @property
    def node_queues(self):
        """
        :rtype: list[NodeQueue]
        """
        return [NodeQueue(v) for v in self._rest_data.get("node_queues", [])]

    @property
    def snap_queues(self):
        """
        :rtype: list[SnapQueue]
        """
        return [SnapQueue(v) for v in self._rest_data.get("snap_queues", [])]


class NodeQueue(RESTMessageResponse):
    def __init__(self, rest_data):
        super(NodeQueue, self).__init__(rest_data)

    @property
    def node_name(self):
        return self._rest_data.get("node_name")

    @property
    def queue(self):
        """
        :rtype: list[SnapQueue]
        """
        return [SnapQueue(v) for v in self._rest_data.get("queue", [])]


class SnapQueue(RESTMessageResponse):
    def __init__(self, rest_data):
        super(SnapQueue, self).__init__(rest_data)

    @property
    def resource_name(self):
        return self._rest_data.get("resource_name")

    @property
    def snapshot_name(self):
        return self._rest_data.get("snapshot_name")

    @property
    def remote_name(self):
        return self._rest_data.get("remote_name")

    @property
    def incremental(self):
        return self._rest_data.get("incremental")

    @property
    def based_on(self):
        return self._rest_data.get("based_on")

    @property
    def start_timestamp(self):
        return self._rest_data.get("start_timestamp")

    @property
    def pref_node(self):
        return self._rest_data.get("pref_node")

    @property
    def queue(self):
        """
        :rtype: list[NodeQueue]
        """
        return [NodeQueue(v) for v in self._rest_data.get("queue", [])]


class ExternalFile(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ExternalFile, self).__init__(rest_data)

    @property
    def path(self):
        return self._rest_data.get("path")

    @property
    def content(self):
        return self._rest_data.get("content")


class FileResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(FileResponse, self).__init__(rest_data)

    @property
    def files(self):
        if isinstance(self._rest_data, list):
            return [ExternalFile(x) for x in self._rest_data]
        return ExternalFile(self._rest_data)


class Schedule(RESTMessageResponse):
    def __int__(self, rest_data):
        super(Schedule, self).__init__(rest_data)

    @property
    def schedule_name(self):
        return self._rest_data["schedule_name"]

    @property
    def full_cron(self):
        return self._rest_data["full_cron"]

    @property
    def inc_cron(self):
        return self._rest_data.get("inc_cron")

    @property
    def keep_local(self):
        return self._rest_data.get("keep_local")

    @property
    def keep_remote(self):
        return self._rest_data.get("keep_remote")

    @property
    def on_failure(self):
        return self._rest_data.get("on_failure")

    @property
    def max_retries(self):
        return self._rest_data.get("max_retries")


class ScheduleListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ScheduleListResponse, self).__init__(rest_data)

    @property
    def schedules(self):
        return [Schedule(x) for x in self._rest_data.get("data", [])]


class ScheduleResource(RESTMessageResponse):
    def __int__(self, rest_data):
        super(ScheduleResource, self).__init__(rest_data)

    @property
    def resource_name(self):
        return self._rest_data["rsc_name"]

    @property
    def remote_name(self):
        return self._rest_data.get("remote_name")

    @property
    def schedule_name(self):
        return self._rest_data.get("schedule_name")

    @property
    def reason(self):
        return self._rest_data.get("reason")

    @property
    def last_snap_time(self):
        """

        :return:
        :rtype: datetime
        """
        ts = self._rest_data.get("last_snap_time", -1)
        return None if ts < 0 else self._unix_epoch_field_value(ts)

    @property
    def last_snap_inc(self):
        """

        :return:
        :rtype: bool
        """
        return self._rest_data.get("last_snap_inc", False)

    @property
    def next_exec_time(self):
        """

        :return:
        :rtype: datetime
        """
        ts = self._rest_data.get("next_exec_time", -1)
        return None if ts < 0 else self._unix_epoch_field_value(ts)

    @property
    def next_exec_inc(self):
        """

        :return:
        :rtype: bool
        """
        return self._rest_data.get("next_exec_inc", False)

    @property
    def next_planned_full(self):
        """

        :return:
        :rtype: datetime
        """
        ts = self._rest_data.get("next_planned_full", -1)
        return None if ts < 0 else self._unix_epoch_field_value(ts)

    @property
    def next_planned_inc(self):
        """

        :return:
        :rtype: datetime
        """
        ts = self._rest_data.get("next_planned_inc", -1)
        return None if ts < 0 else self._unix_epoch_field_value(ts)


class ScheduleResourceListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ScheduleResourceListResponse, self).__init__(rest_data)

    @property
    def schedule_resources(self):
        return [ScheduleResource(x) for x in self._rest_data.get("data", [])]


class ScheduleResourceDetails(RESTMessageResponse):
    def __int__(self, rest_data):
        super(ScheduleResourceDetails, self).__init__(rest_data)

    @property
    def remote_name(self):
        return self._rest_data["remote_name"]

    @property
    def schedule_name(self):
        return self._rest_data["schedule_name"]

    @property
    def controller(self):
        return self._rest_data.get("ctrl")

    @property
    def resource_definition(self):
        return self._rest_data.get("rsc_dfn")

    @property
    def resource_group(self):
        return self._rest_data.get("rsc_grp")


class ScheduleResourceDetailsListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(ScheduleResourceDetailsListResponse, self).__init__(rest_data)

    @property
    def schedule_resources(self):
        return [ScheduleResourceDetails(x) for x in self._rest_data.get("data", [])]


class QuerySizeInfoSpawnResult(RESTMessageResponse):
    def __init__(self, rest_data):
        super(QuerySizeInfoSpawnResult, self).__init__(rest_data)

    @property
    def node_name(self):
        return self._rest_data["node_name"]

    @property
    def stor_pool_name(self):
        return self._rest_data["stor_pool_name"]

    @property
    def stor_pool_oversubscription_ratio(self):
        return self._rest_data["stor_pool_oversubscription_ratio"]


class QuerySizeInfoResponseSpaceInfo(RESTMessageResponse):
    def __init__(self, rest_data):
        super(QuerySizeInfoResponseSpaceInfo, self).__init__(rest_data)

    @property
    def max_vlm_size_in_kib(self):
        return self._rest_data["max_vlm_size_in_kib"]

    @property
    def available_size_in_kib(self):
        return int(self._rest_data["available_size_in_kib"]) if "available_size_in_kib" in self._rest_data else None

    @property
    def capacity_in_kib(self):
        return int(self._rest_data["capacity_in_kib"]) if "capacity_in_kib" in self._rest_data else None

    @property
    def default_max_oversubscription_ratio(self):
        return float(self._rest_data["default_max_oversubscription_ratio"])\
            if "default_max_oversubscription_ratio" in self._rest_data else None

    @property
    def next_spawn_result(self):
        return [QuerySizeInfoSpawnResult(x) for x in self._rest_data["next_spawn_result"]]\
            if "next_spawn_result" in self._rest_data else None


class QuerySizeInfoResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(QuerySizeInfoResponse, self).__init__(rest_data)

    @property
    def space_info(self):
        return QuerySizeInfoResponseSpaceInfo(self._rest_data["space_info"])

    @property
    def reports(self):
        return [ApiCallResponse(x) for x in self._rest_data.get("reports", [])]


class EffectiveProp(RESTMessageResponse):
    def __init__(self, rest_data):
        super(EffectiveProp, self).__init__(rest_data)

    @property
    def type(self):
        return self._rest_data["type"]

    @property
    def value(self):
        return self._rest_data["value"]

    @property
    def descr(self):
        return self._rest_data["descr"]

    @property
    def other(self):
        return [EffectiveProp(x) for x in self._rest_data.get("other", [])]


class PassphraseStatus(RESTMessageResponse):
    def __init__(self, rest_data):
        super(PassphraseStatus, self).__init__(rest_data)

    @property
    def status(self):
        return self._rest_data.get("status", None)


class AuthToken(RESTMessageResponse):
    def __init__(self, rest_data):
        super(AuthToken, self).__init__(rest_data)

    @staticmethod
    def _parse_datetime(value: Optional[str]) -> Optional[datetime]:
        if value is None:
            return None
        m = _ISO_DATETIME_RE.match(value)
        if not m:
            raise ValueError("Invalid ISO 8601 datetime: {0!r}".format(value))

        # datetime only stores microseconds, so pad/truncate the fraction to 6 digits
        # (e.g. nanoseconds ".479092777" -> 479092, milliseconds ".479" -> 479000).
        fraction = m.group("fraction") or ""
        microsecond = int((fraction + "000000")[:6]) if fraction else 0

        tz = m.group("tz")
        if tz == "Z":
            tzinfo = timezone.utc
        elif tz:
            digits = tz[1:].replace(":", "")
            offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            tzinfo = timezone(offset if tz[0] == "+" else -offset)
        else:
            tzinfo = None

        return datetime(
            int(m.group("year")), int(m.group("month")), int(m.group("day")),
            int(m.group("hour")), int(m.group("minute")), int(m.group("second")),
            microsecond, tzinfo)

    @property
    def id(self):
        return self._rest_data["id"]

    @property
    def token(self) -> Optional[str]:
        return self._rest_data.get("token")

    @property
    def description(self) -> str:
        return self._rest_data["description"]

    @property
    def created_at(self) -> datetime:
        return self._parse_datetime(self._rest_data["created_at"])

    @property
    def is_active(self) -> bool:
        return self._rest_data.get("is_active", True)

    @property
    def deleted_at(self) -> Optional[datetime]:
        return self._parse_datetime(self._rest_data.get("deleted_at"))

    @property
    def expires_at(self) -> Optional[datetime]:
        return self._parse_datetime(self._rest_data.get("expires_at"))

    @property
    def ip_filter(self) -> Optional[str]:
        return self._rest_data.get("ip_filter")

    @property
    def is_user_token(self) -> bool:
        return self._rest_data.get("is_user_token", True)


class AuthTokenListResponse(RESTMessageResponse):
    def __init__(self, rest_data):
        super(AuthTokenListResponse, self).__init__(rest_data)

    @property
    def auth_tokens(self) -> List[AuthToken]:
        return [AuthToken(x) for x in self._rest_data.get("list", [])]
