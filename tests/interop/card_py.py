import asyncio, httpx, jwt, json
from a2a.client import A2ACardResolver
from a2a.utils.signing import create_signature_verifier
async def main():
    async with httpx.AsyncClient() as h:
        card = await A2ACardResolver(h, "http://127.0.0.1:18080").get_agent_card()
        jwk = (await h.get("http://127.0.0.1:18080/.well-known/sigpact-card-key.json")).json()
        key = jwt.PyJWK(jwk).key
        v = create_signature_verifier(lambda kid, jku: key, ["EdDSA"])
        v(card); print("python SDK: card signature VERIFIED")
        card.description += "x"
        try: v(card); print("TAMPER NOT DETECTED")
        except Exception as e: print("tampered rejected:", type(e).__name__)
asyncio.run(main())
