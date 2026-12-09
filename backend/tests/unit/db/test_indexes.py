from __future__ import annotations

import pytest
from pymongo.errors import OperationFailure

from app.db.indexes import _ensure_index


class IndexCollectionStub:
    name = "sample_collection"

    def __init__(self, *, first_error=None, indexes=None):
        self.first_error = first_error
        self.indexes = indexes or {}
        self.created = []
        self.dropped = []

    async def create_index(self, keys, *, name, **options):
        self.created.append((keys, name, options))
        if len(self.created) == 1 and self.first_error is not None:
            raise self.first_error
        return name

    async def index_information(self):
        return self.indexes

    async def drop_index(self, name):
        self.dropped.append(name)


@pytest.mark.asyncio
async def test_ensure_index_replaces_legacy_index_with_same_key_pattern():
    collection = IndexCollectionStub(
        first_error=OperationFailure("index options conflict", code=85),
        indexes={"legacy_email": {"key": [("email", 1)]}},
    )

    await _ensure_index(collection, [("email", 1)], unique=True, name="uniq_email")

    assert collection.dropped == ["legacy_email"]
    assert [call[1] for call in collection.created] == ["uniq_email", "uniq_email"]


@pytest.mark.asyncio
async def test_ensure_index_replaces_conflicting_index_name():
    collection = IndexCollectionStub(
        first_error=OperationFailure("index key specs conflict", code=86),
        indexes={"uniq_email": {"key": [("old_email", 1)]}},
    )

    await _ensure_index(collection, [("email", 1)], unique=True, name="uniq_email")

    assert collection.dropped == ["uniq_email"]


@pytest.mark.asyncio
async def test_ensure_index_does_not_drop_unrelated_indexes():
    conflict = OperationFailure("index options conflict", code=85)
    collection = IndexCollectionStub(
        first_error=conflict,
        indexes={"by_status": {"key": [("status", 1)]}},
    )
    collection.create_index = async_create_always_conflicting(collection, conflict)

    with pytest.raises(OperationFailure):
        await _ensure_index(collection, [("email", 1)], unique=True, name="uniq_email")

    assert collection.dropped == []


def async_create_always_conflicting(collection, error):
    async def create_index(keys, *, name, **options):
        collection.created.append((keys, name, options))
        raise error

    return create_index
