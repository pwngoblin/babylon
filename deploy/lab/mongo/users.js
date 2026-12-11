// Users of the lab MongoDB (password "lab" for all of them).
const admin = db.getSiblingDB("admin");
// A second fully privileged user: MG-004 must report it alongside the bootstrap "admin".
admin.createUser({user: "ops", pwd: "lab", roles: [{role: "userAdminAnyDatabase", db: "admin"}]});
// The least-privilege audit role Babylon documents: read the parsed configuration and the user list, nothing else.
admin.createRole({role: "babylonAudit", roles: [], privileges: [
  // usersInfo {forAllDBs: true} needs viewUser on the cluster resource; viewUser on every database is not enough.
  {resource: {cluster: true}, actions: ["getCmdLineOpts", "viewUser"]},
]});
admin.createUser({user: "audit", pwd: "lab", roles: [{role: "babylonAudit", db: "admin"}]});
// An ordinary application user: dbOwner of its own database is not a server-wide privilege.
db.getSiblingDB("shop").createUser({user: "app", pwd: "lab", roles: [{role: "dbOwner", db: "shop"}]});
// An account that can log in but read nothing about the server: the audit must report unknown, never pass.
admin.createUser({user: "weak", pwd: "lab", roles: [{role: "read", db: "shop"}]});
