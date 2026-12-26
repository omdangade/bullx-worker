// build trigger

const enc = new TextEncoder();

async function hmac(key, data) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? enc.encode(key) : key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(data)));
}

async function sha256Hex(data) {
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(data));
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function rfc3986Encode(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) =>
    "%" + c.charCodeAt(0).toString(16).toUpperCase()
  );
}

async function getPresignedPutUrl({
  accessKeyId,
  secretAccessKey,
  region,
  bucket,
  key,
  contentType,
  expiresIn = 900,
}) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const service = "s3";

  const host = `${bucket}.s3.${region}.amazonaws.com`;
  const canonicalUri =
    "/" +
    key
      .replace(/^\/+/, "")
      .split("/")
      .map(rfc3986Encode)
      .join("/");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  const queryParams = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${accessKeyId}/${credentialScope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expiresIn),
    "X-Amz-SignedHeaders": "host",
  };

  const canonicalQueryString = Object.keys(queryParams)
    .sort()
    .map((k) => `${rfc3986Encode(k)}=${rfc3986Encode(queryParams[k])}`)
    .join("&");

  const canonicalHeaders = `host:${host}\n`;
  const signedHeaders = "host";
  const payloadHash = "UNSIGNED-PAYLOAD";

  const canonicalRequest = [
    "PUT",
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = await hmac("AWS4" + secretAccessKey, dateStamp);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, service);
  const kSigning = await hmac(kService, "aws4_request");
  const signature = toHex(await hmac(kSigning, stringToSign));

  return `https://${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;
}

export default {
  async fetch(request, env) {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const accessKeyId = (env.AWS_ACCESS_KEY_ID || "").trim();
    const secretAccessKey = (env.AWS_SECRET_ACCESS_KEY || "").trim();
    const region = (env.AWS_REGION || "ap-south-1").trim();
    const bucket = (env.AWS_S3_BUCKET || env.S3_BUCKET || "").trim();
    const cdnUrl = (env.CLOUDFRONT_URL || "").trim().replace(/\/+$/, "");

    const hasKeys = Boolean(accessKeyId && secretAccessKey && bucket);

    if (request.method === "GET") {
      return new Response(
        JSON.stringify({
          status: "BULL X Upload Worker Running",
          hasKeys,
          region,
          bucketConfigured: Boolean(bucket),
        }),
        {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        }
      );
    }

    if (request.method === "POST") {
      try {
        if (!hasKeys) {
          return new Response(
            JSON.stringify({
              error: "Missing Cloudflare Worker secrets (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, or AWS_S3_BUCKET).",
            }),
            { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
          );
        }

        const body = await request.json();
        const fileName = String(body.fileName || body.key || `upload_${Date.now()}`).replace(/^\/+/, "");
        const contentType = String(body.contentType || "application/octet-stream");
        const folder = body.folder ? String(body.folder).replace(/^\/+|\/+$/g, "") + "/" : "";
        const key = `${folder}${fileName}`;

        const uploadUrl = await getPresignedPutUrl({
          accessKeyId,
          secretAccessKey,
          region,
          bucket,
          key,
          contentType,
        });

        const publicUrl = cdnUrl
          ? `${cdnUrl}/${key}`
          : `https://${bucket}.s3.${region}.amazonaws.com/${key}`;

        return new Response(
          JSON.stringify({
            uploadUrl,
            url: uploadUrl,
            publicUrl,
            key,
          }),
          {
            status: 200,
            headers: { ...corsHeaders, "Content-Type": "application/json" },
          }
        );
      } catch (err) {
        return new Response(
          JSON.stringify({ error: err.message || "Failed to generate presigned URL" }),
          { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }
    }

    return new Response("Method Not Allowed", { status: 405, headers: corsHeaders });
  },
};
