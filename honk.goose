// honk.goose -- Honk package entry at repository root.
//
// Apps import Honk with a single line (no main.build sidecar needed):
//   import honk from "ZeDoExter/Honk@v1.5.0";   // pinned from GitHub
//   import honk from "../Honk";                 // relative local checkout
//
// Opt-in sibling packages live in their own dirs so minimal binaries never
// link extra libraries or shims unless imported:
//   import honk_sqlite from "../Honk/sqlite";
//   import honk_gzip from "../Honk/gzip";
//   import honk_redis from "../Honk/redis";
//   import honk_pg from "../Honk/postgres";
//   import honk_http from "../Honk/http";
//   import honk_tls from "../Honk/tls";
//   import honk_proc from "../Honk/proc";
//   import honk_s3 from "../Honk/s3";
//   import honk_crypto from "../Honk/crypto";

import src.honk_net.honk_net;
import src.honk_ctx.honk_ctx;
import src.honk_serve.honk_serve;
import src.honk_app.honk_app;
import src.honk_static.honk_static;
