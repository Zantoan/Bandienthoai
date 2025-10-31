function oth(role){
    return (request, reply, done)=>{
        if(request.user && request.user.role){
            if(request.user.role === "admin" || request.user.role === role){
                done();
            } else {
                reply.send(`Ban khong duoc phep truy cap. Tinh nang chi danh cho ${role}`);
            }
        } else {
            reply.redirect("/login");
        }
    }
}
module.exports = oth;
