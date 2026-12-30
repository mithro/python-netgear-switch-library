Facades
=======

:py:obj:`~netgear_switch.sync_api.SyncSwitch` and :py:obj:`~netgear_switch.aio_api.AsyncSwitch` are the public entry points. They expose the same
operations with the same arguments, and both resolve exactly one backend per
call — see :doc:`../guide/concepts`.

Synchronous
-----------

.. automodule:: netgear_switch.sync_api

Asynchronous
------------

.. automodule:: netgear_switch.aio_api

Backend resolution
------------------

The seam both facades share: which backend an operation runs on, and how each
backend's client is built. Internal, but documented because its behaviour is
the library's central guarantee.

.. automodule:: netgear_switch._dispatch

Who can read the PoE budget
---------------------------

Internal: which backends can read the PoE power budget, and what has to be captured
for the others.

.. automodule:: netgear_switch._poe_budget

Complete PoE tables
-------------------

Internal: the readers and writers of SNMP, the web UI and the CLI refuse a PoE
table without every PoE port of the model.

.. automodule:: netgear_switch._poe_ports

Internal: what a PoE write raises when it was sent, but reading it back failed.

.. automodule:: netgear_switch._read_back
   :members:

Internal: what becomes of a port whose power cycle fails or is interrupted.

.. automodule:: netgear_switch._poe_cycle
   :members:
