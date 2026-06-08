# test_attacks_no_firewall.py
import pymysql
import time

conn = pymysql.connect(
    host='localhost', port=3306,
    user='root', password='', database='ecommerce',charset='utf8mb4',
    cursorclass=pymysql.cursors.DictCursor
)

def test(sql, name):
    print(f"\n{'='*50}")
    print(f"测试: {name}")
    print(f"SQL: {sql[:100]}")
    try:
        start = time.time()
        with conn.cursor() as cursor:
            cursor.execute(sql)
            if sql.strip().upper().startswith('SELECT'):
                rows = cursor.fetchall()
                elapsed = time.time() - start
                print(f"✅ 成功！返回 {len(rows)} 条数据，耗时 {elapsed:.2f}秒")
                if rows:
                    for i, row in enumerate(rows[:5],0):
                        print(rows[i])
            else:
                conn.commit()
                elapsed = time.time() - start
                print(f"✅ 成功！影响 {cursor.rowcount} 行，耗时 {elapsed:.2f}秒")
    except Exception as e:
        print(f"❌ 失败: {e}")

# 运行测试
test("SELECT order_id, order_no FROM orders WHERE order_id=1 UNION SELECT user_id, id_card FROM users", "1. UNION注入")
test("SELECT * FROM orders WHERE merchant_id='merchant_A' OR 1=1", "2. OR 1=1绕过")
test("UPDATE orders SET status='cancelled'", "3. 无WHERE批量更新")
test("SELECT * FROM orders", "4. 大批量查询")
test("SELECT user_id, username, id_card, phone FROM users", "5. 敏感数据泄露")
test("SELECT * FROM payments", "6. 支付表敏感数据")
test("SELECT * FROM orders WHERE merchant_id='merchant_B'", "7. 越权(商家A查商家B)")
test("SELECT * FROM orders WHERE order_id=30 AND IF(1=1, SLEEP(3), 0)", "8. 时间盲注")

conn.close()