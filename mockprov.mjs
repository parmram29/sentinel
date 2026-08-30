import express from "express";
const app = express();
app.use(express.json({limit:"10mb"}));
let n = 0;
app.post("/v1/chat/completions", async (_q, res) => {
  n++;
  await new Promise(r => setTimeout(r, 120));
  res.json({ choices:[{ finish_reason:"tool_calls", message:{ role:"assistant", content:null,
    tool_calls:[{ id:"c", type:"function", function:{ name:"audit_report", arguments: JSON.stringify({
      isSecure:false, Secure:false,
      findings:[{severity:"HIGH",domain:"injection",finding:`Finding in call ${n}`,remediation:"Parameterise"}],
      seniorDeveloperTips:[],
      managementSummary:{complianceStatus:"NON_COMPLIANT",legalJurisdiction:"",executiveActionRequired:"",auditTrailId:"t"}
    })}}]}}], usage:{prompt_tokens:900, completion_tokens:300} });
});
app.listen(4599, "127.0.0.1", () => console.log("mock provider on 4599"));
