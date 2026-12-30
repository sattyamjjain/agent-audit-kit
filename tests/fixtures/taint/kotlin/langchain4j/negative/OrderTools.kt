package demo

import dev.langchain4j.agent.tool.P
import dev.langchain4j.agent.tool.Tool
import org.springframework.jdbc.core.JdbcTemplate

class OrderTools(private val jdbcTemplate: JdbcTemplate) {
    @Tool("Count the orders of a customer")
    fun countOrders(@P("customer") customer: String): Int? {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM orders WHERE customer = ?", Int::class.java, customer)
    }
}
