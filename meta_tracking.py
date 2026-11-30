"""Read-only, cookie-bound browser conversion data; never changes an order."""
from decimal import Decimal, InvalidOperation
from hashlib import sha256


def purchase_event(order):
    if not order or str(order.get("payment_status", "")).lower() != "paid":
        return None
    if not order.get("id"):
        return None
    try:
        amount = Decimal(str(order.get("total_amount")))
    except (InvalidOperation, ValueError, TypeError):
        return None
    if not amount.is_finite() or amount < 0:
        return None
    # No names, contact details, product names or payment references go to Meta.
    return {
        "event_id": sha256(f"herset-purchase-{order['id']}".encode()).hexdigest(),
        "value": float(amount),
        "currency": "TWD",
    }


def session_purchase(db, visitor):
    """Only inspect the order belonging to this checkout/session."""
    order_id = visitor.get("meta_checkout_order_id") or visitor.get("pending_order_id")
    trade_no = visitor.get("current_trade_no")
    if not order_id and not trade_no:
        return None
    query = db.table("orders").select("id,member_id,payment_status,total_amount")
    query = query.eq("id", order_id) if order_id else query.eq("MerchantTradeNo", trade_no)
    rows = query.limit(1).execute().data or []
    if not rows:
        return None
    order = rows[0]
    if order.get("member_id"):
        if str(order["member_id"]) != str(visitor.get("member_id")):
            return None
    elif str(order.get("id")) != str(visitor.get("pending_order_id")):
        return None
    return purchase_event(order)
