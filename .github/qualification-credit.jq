.data
| has("limit_reset") and .limit_reset == null
  and .include_byok_in_limit == true
  and (.limit | type == "number") and .limit <= 5
  and (.limit_remaining | type == "number")
  and .limit_remaining >= 1 and .limit_remaining <= .limit
