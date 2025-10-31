// Require the framework and instantiate it
const fastify = require('fastify')({ logger: true })
//SECRETKEY
const { SECRETKEY } = require("./config");
//ọbjectId
const{ObjectId}= require("@fastify/mongodb");
//import auth
const auth = require("./auth-hook");
//import oth
const oth = require("./oth-hook");
//ket nối database
fastify.register(require('@fastify/mongodb'), {
    forceClose: true,
    url: 'mongodb://localhost:27017/shopdb'
});
//dang ki static
const path = require('node:path')
fastify.register(require('@fastify/static'),{
    root: path.join(__dirname,"public"),
    prefix: "/public/",
})
//Khai báo pug
fastify.register(require("@fastify/view"),{
    engine:{
        pug: require('pug')
    },
    root: "./views",
    propertyName: "render",
})
//dawng ki formbody
fastify.register(require('@fastify/formbody'))
//ham password
const {randomBytes, createHmac}= require("node:crypto")
// dangg ki cookie
fastify.register(require("@fastify/cookie"),{hook: "onRequest"})
//dawng kis jsonwwebtoken
const jwt = require("jsonwebtoken")
// ==============trang chủ======================
fastify.get("/", async function(request, reply){
  let user = null;
  const token = request.cookies?.token;
  if (token) {
    try {
      user = jwt.verify(token, SECRETKEY);
    } catch (err) {
      user = null;
    }}
  const banners = await this.mongo.db.collection("banners").find().toArray();
  return reply.render("home.pug",{user , banners})
})

//======================trang đăng kí==============================
fastify.get("/register", function(request, reply){
  reply.render("register.pug")
})
fastify.post('/register', async function(request, reply){
  const { fullname, email, password, confirmPassword } = request.body;
  if (password !== confirmPassword) {
    return reply.send('Mật khẩu xác nhận không khớp!');
  }
  const existing = await fastify.mongo.db.collection('users').findOne({ email });
  if (existing) {
    return reply.send('Email đã được sử dụng!');
  }
  const salt=randomBytes(16).toString('hex');//ma hoa mat khau
  const hmac=createHmac("sha256",salt);//giai ma mat khau
  const hpass= hmac.update(request.body.password).digest("hex");

  await fastify.mongo.db.collection('users').insertOne({
    fullname: request.body.fullname,
    email: request.body.email,
    salt,
    hpass,
    role: 'user',
  });
  return reply.redirect('/login');
});

//====================================trang dang nhap=================================
fastify.get("/login", function(request, reply){
  reply.render("login.pug")
})
fastify.post("/login", async function(request, reply){
    const user = await this.mongo.db.collection("users").findOne({email: request.body.email});
    if(user){
        const newHpass= createHmac("sha256",user.salt).update(request.body.password).digest("hex");
        if(newHpass == user.hpass){
            const token = jwt.sign({email: user.email, fullname: user.fullname, role: user.role}, SECRETKEY);//tao token
            reply.cookie('token', token);
            // Chuyển hướng theo vai trò
            if (user.role === "admin") {
                return reply.redirect("/admin/users");
            } else if (user.role === "sale") {
                return reply.redirect("/admin/users");
            } else {
                return reply.redirect("/");
            }
        } else{
            return reply.send("Password wrong");
        }
    }else{
       return reply.send(`${request.body.username} khong ton tai`);
    }
})

//quản trị 
fastify.get("/admin", { onRequest: [auth, oth("sale")] },function(request, reply){
  reply.render("admin.pug",{user: request.user})
})

//==================================quản lí người dùng================================
fastify.get("/admin/users", { onRequest: [auth, oth("sale")] } ,async function(request, reply){
    const users = await this.mongo.db.collection("users").find({}).toArray();
    return reply.render('users',{users, user: request.user});
})

// thêm user
fastify.get("/admin/users/create-user", { onRequest: [auth, oth("admin")] }, function(request, reply) {
  reply.render("create-user.pug");
});
fastify.post("/admin/users/create-user", { onRequest: [auth, oth("admin")] }, async function (request, reply){
  const { fullname, email, password, role} = request.body;
  const existing = await fastify.mongo.db.collection('users').findOne({ email });
  if (existing) {
    return reply.send('Email đã được sử dụng!');
  }
  const salt=randomBytes(16).toString('hex');//ma hoa mat khau
  const hmac=createHmac("sha256",salt);//giai ma mat khau
  const hpass= hmac.update(request.body.password).digest("hex");

  await fastify.mongo.db.collection('users').insertOne({
    fullname: request.body.fullname,
    email: request.body.email,
    salt,
    hpass,
    role: request.body.role,
  });
  return reply.redirect("/admin/users")
})

//sửa user
fastify.get("/admin/users/update-user/:id", { onRequest: [auth, oth("admin")] }, async function(request, reply) {
  const user = await this.mongo.db.collection("users").findOne({_id: new ObjectId(request.params.id)});
  return reply.render("update-user.pug",{user})
});
fastify.post("/admin/users/update-user/:id", async function (request, reply) {
  const { fullname, email, password, role } = request.body;
  const updateData = {
    fullname: fullname,
    email: email,
    role: role,
  };
  if (password && password.trim() !== "") {
    const salt = randomBytes(16).toString("hex");
    const hmac = createHmac("sha256", salt);
    const hashedPassword = hmac.update(password).digest("hex");
    updateData.password = hashedPassword;
    updateData.salt = salt;
  }
  await this.mongo.db.collection("users").updateOne({ _id: new ObjectId(request.params.id) },
    {
      $set: updateData,
    }
  );
  return reply.redirect("/admin/users");
});

//xóa user
fastify.get("/admin/users/delete-user/:id", { onRequest: [auth, oth("admin")] }, async function(request,reply){
  const result = await this.mongo.db.collection("users").deleteOne({_id: new ObjectId(request.params.id)});
  return reply.redirect("/admin/users");
})

//=======================danh sach sản phẩm==================================
fastify.get("/products", async function (request, reply) {
  let user = null;
  const token = request.cookies?.token;
  if (token) {
    try {
      user = jwt.verify(token, SECRETKEY);
    } catch (err) {
      user = null;
    }}
  const products = await this.mongo.db.collection("products").find({}).toArray();
  return reply.render("products.pug", { products, user });
});

//===============================quan li san phâm==============================
fastify.get("/admin/manage-products", { onRequest: [auth, oth("sale")] }, async function (request, reply) {
  const products = await this.mongo.db.collection("products").find({name:/^.{1,}$/}).sort({price:1}).toArray();
  return reply.render("manage-products.pug", { products, user: request.user });
});
//dăng ksi fastify/multipart
fastify.register(require('@fastify/multipart'));

//import hàm pump() để xử lý stream
const pump = require("pump");
const fs = require("fs");

//thêm sản phẩm
fastify.get("/admin/manage-products/create-product", { onRequest: [auth, oth("sale")] }, function(request, reply) {
  reply.render("create-product.pug", { user: request.user });
});
fastify.post("/admin/manage-products/create-product", { onRequest: [auth, oth("sale")] }, async function (request, reply) {
  const data = await request.file(); // lấy file từ form
  const { filename, file } = data;
  const uniqueName = Date.now() + "-" + filename;
  const uploadDir = path.join(__dirname, "./public/uploads/");
  const filePath = path.join(uploadDir, uniqueName);
  // LƯU FILE XUỐNG MÁY CHỦ
  await pump(file, fs.createWriteStream(filePath));
  const fields = data.fields; 
  const name = fields.name.value;
  const describe = fields.describe.value;
  const price = Number(fields.price.value);
  // Lưu MongoDB 
  await fastify.mongo.db.collection("products").insertOne({
    name,
    price,
    describe,
    image: "/public/uploads/" + uniqueName  
  });
  return reply.redirect("/admin/manage-products");
});

// sửa sản phẩm
fastify.get("/admin/manage-products/update-product/:id", { onRequest: [auth, oth("admin")] }, async function (request, reply) {
  const product = await this.mongo.db.collection("products").findOne({ _id: new ObjectId(request.params.id) });
  if(!product) return reply.send("Sản phẩm không tồn tại");
  return reply.render("update-product.pug", { product });
});

fastify.post("/admin/manage-products/update-product/:id", { onRequest: [auth, oth("admin")] }, async function (request, reply) {
  const parts = request.parts();
  const updateData = {};
  let imagePath = null;
  // Đọc từng phần của form
  for await (const part of parts) {
    if (part.file && part.filename) {
      // Nếu người dùng có tải lên ảnh mới
      const uniqueName = Date.now() + "-" + part.filename;
      const uploadDir = path.join(__dirname, "./public/uploads/");
      const filePath = path.join(uploadDir, uniqueName);
      await pump(part.file, fs.createWriteStream(filePath));
      imagePath = "/public/uploads/" + uniqueName;
    } else if (part.type === "field") {
      updateData[part.fieldname] = part.value;
    }}
      if(updateData.price >10000)
        updateData.price = Number(updateData.price);
      else(reply.send("giá phải lớn hơn 10000"));
  // Lấy ảnh cũ nếu người dùng không chọn ảnh mới
  const oldProduct = await this.mongo.db.collection("products").findOne({ _id: new ObjectId(request.params.id) });
  if (!imagePath) imagePath = oldProduct.image;
  // Cập nhật sản phẩm
  await this.mongo.db.collection("products").updateOne(
    { _id: new ObjectId(request.params.id) },
    {
      $set: {
        name: updateData.name,
        describe: updateData.describe,
        price: updateData.price,
        image: imagePath,
      },
    }
  );
  return reply.redirect("/admin/manage-products");
});

//xóa sản phẩm
fastify.get("/admin/manage-products/delete-product/:id", { onRequest: [auth, oth("admin")] },async function(request,reply){
  const result = await this.mongo.db.collection("products").deleteOne({_id: new ObjectId(request.params.id)});
  return reply.redirect("/admin/manage-products");
})

// ========================chi tiết sản phẩm================================
  fastify.get("/product/:id", { onRequest: [auth]}, async function(request, reply){
  const product = await this.mongo.db.collection("products").findOne({_id: new ObjectId(request.params.id)});
  if(!product) return reply.send("Sản phẩm không tồn tại");
  return reply.render("product-detail.pug", {user: request.user, product});
});

// ============================Danh sách banner====================================
fastify.get("/admin/manage-banners", { onRequest: [auth, oth("sale")] }, async function (request, reply) {
  const banners = await this.mongo.db.collection("banners").find().toArray();
  return reply.render("manage-banners.pug", { banners, user: request.user});
});
//thêm banner
fastify.get("/admin/manage-banners/create-banner", { onRequest: [auth, oth("admin")] }, function (request, reply) {
  reply.render("create-banner.pug", { user: request.user });
});
fastify.post("/admin/manage-banners/create-banner", { onRequest: [auth, oth("admin")] }, async function (request, reply) {
  const data = await request.file(); // lấy dữ liệu từ form
  const { filename, file, fields } = data;
  const uniqueName = Date.now() + "-" + filename;
  const uploadDir = path.join(__dirname, "./public/uploads/");
  const filePath = path.join(uploadDir, uniqueName);
  // Lưu file xuống máy chủ
  await pump(file, fs.createWriteStream(filePath));
  // Lấy dữ liệu từ form
  const title = fields.title.value;
  // Lưu MongoDB
  await fastify.mongo.db.collection("banners").insertOne({
    title,
    image: "/public/uploads/" + uniqueName,
  });
  return reply.redirect("/admin/manage-banners");
});

// Xóa banner
fastify.get("/admin/manage-banners/delete-banner/:id", { onRequest: [auth, oth("admin")] }, async function (request, reply) {
  const result= await this.mongo.db.collection("banners").deleteOne({ _id: new ObjectId(request.params.id) });
  return reply.redirect("/admin/manage-banners");
});

// =======================================Hiển thị trang liên hệ==================================
fastify.get("/contact", function (request, reply) {
  let user = null;
  const token = request.cookies?.token;
  if (token) {
    try {
      user = jwt.verify(token, SECRETKEY);
    } catch (err) {
      user = null;
    }}
  reply.render("contact.pug",{user});
});

// Xử lý form liên hệ
fastify.post("/contact", async function (request, reply) {
  const { name, email, message } = request.body;
  await this.mongo.db.collection("contacts").insertOne({
    name,
    email,
    message,
    createdAt: new Date(),
  });
  return reply.redirect("/contact");
});
// ===========================quan li đánh gi lien he cua khach====================
fastify.get("/admin/manage-contacts", { onRequest: [auth, oth("sale")] }, async function (request, reply) {
  const contacts = await this.mongo.db.collection("contacts").find().sort({ createdAt: -1 }).toArray();
  return reply.render("manage-contacts.pug", { contacts, user: request.user });
});

// Xóa liên hệ
fastify.get("/admin/manage-contacts/delete/:id", { onRequest: [auth, oth('admin')] }, async function (request, reply) {
  const result= await this.mongo.db.collection("contacts").deleteOne({_id: new ObjectId(request.params.id)});
  return reply.redirect("/admin/manage-contacts");
});

//=============================================== Trang giỏ hàng=========================================
fastify.get("/cart", { onRequest: [auth] }, async function (request, reply) {
  // dùng email để phân biệt người dùng
  const cart = await this.mongo.db.collection("carts").find({ userEmail : request.user.email }).toArray();
  return reply.render("cart.pug", { cart, user: request.user });
});

// Thêm vào giỏ hàng
fastify.get("/cart/add/:id", { onRequest: [auth] }, async function (request, reply) {
  const userEmail = request.user.email; // Lấy email người dùng
  const productId = new ObjectId(request.params.id);// lấy id sản phẩm
  // Tìm sản phẩm
  const product = await this.mongo.db.collection("products").findOne({ _id: productId });
  //kiểm tra sản phẩm tồn tại
  if (!product) {
    return reply.code(404).send("Sản phẩm không tồn tại");
  }
  const carts = this.mongo.db.collection("carts");// lấy collection carts
  // Kiểm tra xem sản phẩm này đã có trong giỏ chưa
  const existing = await carts.findOne({ userEmail, productId });
  if (existing) {
    // Nếu có rồi thì tăng số lượng
    await carts.updateOne(
      { userEmail, productId },
      { $inc: { quantity: 1 } }//tăng số lượng lên 1
    );
  } else {
    // Nếu chưa có thì thêm mới
    await carts.insertOne({
      userEmail,
      productId,
      name: product.name,
      price: product.price,
      image: product.image,
      quantity: 1
    });
  }
  return reply.redirect("/cart");
});

// Xóa sản phẩm khỏi giỏ
fastify.get("/cart/remove/:id", { onRequest: [auth] }, async function (request, reply) {
  const result= await this.mongo.db.collection("carts").deleteOne({_id: new ObjectId(request.params.id)});
  return reply.redirect("/cart");
});

//==================================Dăng xuất======================================
fastify.get("/logout", function (request, reply) {
    reply.clearCookie("token");
    reply.redirect("/");
});

// Run the server!
fastify.listen({ port: 3000 }, (err) => {
  if (err) {
    fastify.log.error(err)
    process.exit(1)
  }
})
