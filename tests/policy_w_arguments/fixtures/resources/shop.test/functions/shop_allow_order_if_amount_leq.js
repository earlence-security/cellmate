export default function allowOrderIfAmountLeq(params, input) {
  const { max_amount } = params;
  const { total_amount } = input;
  if (typeof max_amount !== "number" || typeof total_amount !== "number") return false;
  return total_amount <= max_amount;
}
