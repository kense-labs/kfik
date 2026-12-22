import kgateway;
import std;
import os;
import kboot;
import src.application.gateway;
fn main() {
    var cfg=kgateway::GatewayConfig { .. };
    var next=kgateway::GatewayConfig { .. };
    var ns:u8[>..]=[];
    var state=gateway::State { .. };
    if !env("KFIK_NAMESPACE",ns) || ns.len==0 || !gateway::refresh(cfg,state) {exit(1);}
    var app=kboot::configure("kfik","1.5.0");
    app.host="0.0.0.0";
    app.port=18080;
    let rc=kboot::serve_forever(app,0) {tick,req,resp,now=>
        if !tick {
            if state.alternate {
                if gateway::refresh(cfg,state) {state.alternate=false;}
            } else if gateway::refresh(next,state) {state.alternate=true;}
            if state.alternate {gateway::handle(next,state,ns[..],req,resp);}
            else {gateway::handle(cfg,state,ns[..],req,resp);}
        }
    };
    exit(rc);
}
