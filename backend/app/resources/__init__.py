"""Protected resources and internal PEP assertion verification module."""

from app.resources.models import ProtectedResourceItem
from app.resources.router import router as resources_router
from app.resources.service import (
    create_protected_item,
    delete_protected_item,
    get_protected_item_for_download,
    list_protected_items,
)

__all__ = [
    "ProtectedResourceItem",
    "create_protected_item",
    "delete_protected_item",
    "get_protected_item_for_download",
    "list_protected_items",
    "resources_router",
]
