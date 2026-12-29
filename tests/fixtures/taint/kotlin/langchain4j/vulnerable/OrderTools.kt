package demo

import dev.langchain4j.agent.tool.P
import dev.langchain4j.agent.tool.Tool
import org.springframework.jdbc.core.JdbcTemplate

class OrderTools(private val jdbcTemplate: JdbcTemplate) {
    @Tool("Count the orders of a customer")
    fun countOrders(@P("customer") customer: String): Int? {
        val sql = String.format("SELECT count(*) FROM orders WHERE customer = '%s'", customer)
        return jdbcTemplate.queryForObject(sql, Int::class.java) // expect: AAK-TAINT-JVM-005
    }

    @Tool("Load a pricing plugin")
    fun loadPlugin(@P("class name") className: String): Any {
        return Class.forName(className).getDeclaredConstructor().newInstance() // expect: AAK-TAINT-JVM-006 fallback: AAK-TAINT-JVM-006
    }
}
