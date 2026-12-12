import Foundation

let peer = String(repeating: "a", count:64)
let snapshot: Payload = ["mode":"questions","peer":peer]
let role = RestrictedRole.from(snapshot, displayOnly:false)!
precondition(role == .questions)
precondition(RestrictedRole.from(snapshot, displayOnly:true) == nil)
precondition(RestrictedRole.from(["mode":"owner"], displayOnly:false) == nil)
precondition(RestrictedRole.from(["mode":"questions", "peer":"short"], displayOnly:false) == nil)
precondition(RestrictedRole.from(["mode":"display"], displayOnly:true) == .display)
precondition(RestrictedRole.display.request(.cancel, id:"x") == nil)
precondition(RestrictedRole.review.request(.submit, id:"x") == nil)
let id = UUID().uuidString.lowercased()
let (op, data) = role.request(.submit, id:id, text:"Can I ask?")!
precondition(op == "ask-person" && data.count == 2 && data["id"] as? String == id && data["text"] as? String == "Can I ask?")
precondition(role.request(.check, id:id)?.0 == "person-status")
precondition(role.request(.cancel, id:id)?.0 == "cancel-person")
precondition(role.request(.submit, id:id, text:"   ") == nil)
precondition(role.request(.submit, id:id, text:"\u{0}abc") == nil)
precondition(role.request(.submit, id:id, text:String(repeating:"a", count:role.inputLimit)) != nil)
precondition(role.request(.submit, id:id, text:String(repeating:"a", count:role.inputLimit-1)+"é") == nil)
let action = RestrictedRole.companion
precondition(action.request(.submit, id:id, text:"abc") == nil)
precondition(action.request(.submit, id:id, text:"", offer:"example")?.0 == "ask")
precondition(action.request(.check, id:id)?.0 == "status")
precondition(action.request(.cancel, id:id)?.0 == "cancel")
let token = String(repeating: "A", count:43)
let address = "https://10.8.0.1:8443/"
let valid = try Link(address+"#"+token)
precondition(valid.origin == "https://10.8.0.1:8443")
valid.close()
for bad in ["https://example.invalid:8443/", "http://10.8.0.1:8443/", "https://10.8.0.1:8443/a", "https://10.8.0.1:8443/?a", "https://192.0.2.1:8443/", "https://u@10.8.0.1:8443/"] {
   precondition((try? Link(bad+"#"+token)) == nil)
}
precondition((try? Link(address+"#"+token+"x")) == nil)
func deadline(_ code:Int,_ ttl:String) throws -> ContinuousClock.Instant? {
    try Link.deadline(HTTPURLResponse(url: URL(string: address)!, statusCode: code, httpVersion: "HTTP/1.1", headerFields:["X-Loop-Remaining-Ms":ttl])!)
}
let future = try deadline(200,"5000")!
precondition(future > ContinuousClock.now)
for (code, ttl) in [(403,"100"), (200,"0"), (200,"broken")] {
    do { _ = try deadline(code,ttl); fatalError("accepted expired link") } catch LinkError.expired { }
}
print("PASS private link, TTL, role restrictions, question payloads, UTF-8 and action routing")
