const {app,ready}=require('../../server.js');
module.exports=async(req,res)=>{await ready;return app(req,res)};
