import asyncio, base64, httpx, sys
from a2a.client import create_client, ClientConfig
from a2a.types import a2a_pb2 as pb
async def main():
    import os; url = os.environ.get("A2A_URL","http://127.0.0.1:18080"); D = os.environ.get("A2A_DIR","/tmp/ext/out2"); ca = os.environ.get("A2A_CA")
    cfg = ClientConfig(streaming=False, supported_protocol_bindings=["HTTP+JSON"], httpx_client=httpx.AsyncClient(verify=ca) if ca else None)
    c = await create_client(url, client_config=cfg)
    raw = base64.b64decode(open(D+"/create_1.b64").read())
    msg = pb.Message(message_id="m1", role=pb.ROLE_USER, parts=[pb.Part(raw=raw, media_type="application/sigpact+cbor")])
    async for ev in c.send_message(pb.SendMessageRequest(message=msg)):
        print("send ->", str(ev)[:300].replace("\n"," "))
    t = await c.get_task(pb.GetTaskRequest(id="interop-1"))
    print("state", pb.TaskState.Name(t.status.state))
    open(D+"/approve","w").write("interop-1")
    for _ in range(60):
        await asyncio.sleep(.2)
        t = await c.get_task(pb.GetTaskRequest(id="interop-1"))
        if t.status.state == pb.TASK_STATE_COMPLETED: break
    print("state", pb.TaskState.Name(t.status.state))
    try:
        await c.get_task(pb.GetTaskRequest(id="nope"))
    except Exception as e: print("unknown task ->", type(e).__name__, str(e)[:200])
    try:
        await c.cancel_task(pb.CancelTaskRequest(id="interop-1"))
    except Exception as e: print("cancel ->", type(e).__name__, str(e)[:200])
    await c.close()
asyncio.run(main())
