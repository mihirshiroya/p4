import test from "node:test"
import assert from "node:assert/strict"
import { matches, severity, buckets } from "../src/model.ts"

test("search combines incident metadata and network evidence, respecting status",()=>{
  const alert={risk:80,src_ip:"192.0.2.5"}
  const incident={assignee:"Ada",status:"open"}
  for(const term of ["ada"," HIGH ","192.0.2"]) assert.equal(matches(alert,incident,term,"open"),true)
  assert.equal(matches(alert,incident,"ada","closed"),false)
  assert.deepEqual([59,60,79,80].map(severity),["Low","Medium","Medium","High"])
})

test("alert histogram handles empty, identical, unordered and endpoint times",()=>{
  const flow=timestamp=>({timestamp})
  const a=flow("2025-01-01"), b=flow("2025-01-02"), c=flow("2025-01-03")
  assert.deepEqual(buckets([],2).bins,[0,0])
  assert.deepEqual(buckets([a,a],2).bins,[0,2])
  assert.deepEqual(buckets([c,a,c,b],3).bins,[1,1,2])
})
