// VORÜBERGEHEND (Umzug von Vercel auf den eigenen Server, 01.12.2026) – wird direkt danach wieder entfernt.
// Gibt die Env-Werte NUR verschlüsselt aus (RSA-OAEP + AES-GCM). Lesen kann sie nur der Server mit dem privaten Schlüssel.
import { constants, createCipheriv, publicEncrypt, randomBytes } from "node:crypto"

export const dynamic = "force-dynamic"
export const runtime = "nodejs"

const PUB = `-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA1dtv+FpTbetAnbAjLcDY
8KJiyuXjgNZsi0nfMFvXWv6YoBAXmUE4A0X6BzH78sf43/5bRSKAxgRS8RVtbV7/
wTa2JBRR6JoudRYxoLNTfsZMKCap8COJoAFQRFbDYIS8Es9amrHHo4IOAbwVuR0Z
ElF1JChhWfQnoae9AaSwQL8p4/KzsNZ8j5IDCU2aloAnojfD/I2M46VK01nkPBZu
rIHtfr5aIEipgWka06NC2eHGD/Jc9ph/N8hkBfEK2C1GQ9R+JsfToBErJzUNhnKB
Wab0mGhkaIdwkYSWzQWvdeqiM+l+Rv+muqaSrdms3fN357LkgkZ/JEW92ar0MY/0
n6drZCOQ2xtmw6O3e03nNNeaEwdgLjdXKCT8Mau5VRDI/FsmGhYCZL1DKezM8Mga
NgcUPlSh+8p5NASN/GLzQafmlauPiwPdW97EBjRxdR7HgFqIeKtHdvDbad3nt2Gy
vVxLoKEpADzt37FrcoUj+wbJUdy+Ov5XtuqYhWVIDNIDAgMBAAE=
-----END PUBLIC KEY-----`
const NAMEN = ["DATABASE_URL","DIRECT_DATABASE_URL","APP_SECRET"]

export function GET() {
  const daten = JSON.stringify(Object.fromEntries(NAMEN.filter((n) => process.env[n] !== undefined).map((n) => [n, process.env[n]])))
  const key = randomBytes(32)
  const iv = randomBytes(12)
  const c = createCipheriv("aes-256-gcm", key, iv)
  const d = Buffer.concat([c.update(daten, "utf8"), c.final()])
  return Response.json(
    {
      k: publicEncrypt({ key: PUB, oaepHash: "sha256", padding: constants.RSA_PKCS1_OAEP_PADDING }, key).toString("base64"),
      iv: iv.toString("base64"),
      tag: c.getAuthTag().toString("base64"),
      d: d.toString("base64"),
    },
    { headers: { "cache-control": "no-store" } },
  )
}
