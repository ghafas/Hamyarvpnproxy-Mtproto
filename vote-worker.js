const ORIGIN = "https://ghafas.github.io";
function cors() {
  return {"Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Methods":"GET,POST,OPTIONS",
    "Access-Control-Allow-Headers":"Content-Type", "Content-Type":"application/json"};
}
async function hash(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
export default {
  async fetch(request, env) {
    const headers=cors();
    if(request.method==="OPTIONS") return new Response(null,{headers});
    if(!env.VOTES) return new Response(JSON.stringify({error:"KV binding VOTES is missing"}),{status:500,headers});
    const url=new URL(request.url);
    if(request.method==="GET" && url.pathname==="/votes") {
      const id=url.searchParams.get("id")||"";
      if(!/^[a-f0-9]{20}$/.test(id)) return new Response(JSON.stringify({error:"invalid id"}),{status:400,headers});
      const votes=await env.VOTES.get("count:"+id,"json")||{up:0,down:0};
      return new Response(JSON.stringify(votes),{headers});
    }
    if(request.method==="POST" && url.pathname==="/vote") {
      let body; try { body=await request.json(); } catch { return new Response(JSON.stringify({error:"invalid JSON"}),{status:400,headers}); }
      const id=String(body.id||""), kind=String(body.kind||"");
      if(!/^[a-f0-9]{20}$/.test(id)||!["up","down"].includes(kind)) return new Response(JSON.stringify({error:"invalid vote"}),{status:400,headers});
      const ip=request.headers.get("CF-Connecting-IP")||"anonymous";
      const voter=await hash(ip+"|"+id);
      const voteKey="voter:"+id+":"+voter;
      const previous=await env.VOTES.get(voteKey);
      const counts=await env.VOTES.get("count:"+id,"json")||{up:0,down:0};
      if(previous!==kind) {
        if(previous==="up") counts.up=Math.max(0,counts.up-1);
        if(previous==="down") counts.down=Math.max(0,counts.down-1);
        counts[kind]++;
        await env.VOTES.put(voteKey,kind);
        await env.VOTES.put("count:"+id,JSON.stringify(counts));
      }
      return new Response(JSON.stringify({ok:true,myVote:kind,...counts}),{headers});
    }
    return new Response(JSON.stringify({error:"not found"}),{status:404,headers});
  }
};
