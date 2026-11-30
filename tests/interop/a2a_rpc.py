import asyncio, base64, httpx, os
from a2a.client import create_client, ClientConfig
from a2a.types import a2a_pb2 as pb
async def main():
    url = os.environ.get("A2A_URL","http://127.0.0.1:18080"); D = os.environ.get("A2A_DIR","/tmp/ext/out2"); ca = os.environ.get("A2A_CA")
    cfg = ClientConfig(streaming=True, supported_protocol_bindings=["JSONRPC"], httpx_client=httpx.AsyncClient(verify=ca) if ca else None)
    c = await create_client(url, client_config=cfg)
    raw = base64.b64decode(open(D+"/create_1.b64").read())
    msg = pb.Message(message_id="m1", role=pb.ROLE_USER, parts=[pb.Part(raw=raw, media_type="application/sigpact+cbor")])
    seen = []
    async for ev in c.send_message(pb.SendMessageRequest(message=msg)):
        kind = ev.WhichOneof("payload") if hasattr(ev, "WhichOneof") else "?"
        st = ev.task.status.state if ev.HasField("task") else ev.status_update.status.state
        seen.append(pb.TaskState.Name(st))
    print("stream 1 states:", seen)
    open(D+"/approve","w").write("interop-1")
    await asyncio.sleep(0.5)
    t = await c.get_task(pb.GetTaskRequest(id="interop-1"))
    print("after approve:", pb.TaskState.Name(t.status.state))
    lst = await c.list_tasks(pb.ListTasksRequest())
    print("list:", [(x.id, pb.TaskState.Name(x.status.state)) for x in lst.tasks], "total", lst.total_size)
    # resubscribe to a finished task is refused
    try:
        async for ev in c.subscribe(pb.SubscribeToTaskRequest(id="interop-1")): pass
    except Exception as e: print("subscribe finished ->", type(e).__name__)
    try: await c.get_task(pb.GetTaskRequest(id="nope"))
    except Exception as e: print("unknown task ->", type(e).__name__)
    try: await c.cancel_task(pb.CancelTaskRequest(id="interop-1"))
    except Exception as e: print("cancel no envelope ->", type(e).__name__)
    await c.close()
asyncio.run(main())
