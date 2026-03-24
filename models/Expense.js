const mongoose = require("mongoose");

const expenseSchema = new mongoose.Schema({
  title: String,
  amount: Number,
  type: String, // income or expense
  category: String, // e.g., Food, Transport, Entertainment, Bills, Shopping
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  date: {
    type: Date,
    default: Date.now
  }
});

module.exports = mongoose.model("Expense", expenseSchema);