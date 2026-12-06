package demo;

import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import org.springframework.jdbc.core.JdbcTemplate;

public class OrderTools {
    private final JdbcTemplate jdbcTemplate;

    public OrderTools(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Tool("Count the orders of a customer")
    public Integer countOrders(@P("customer") String customer) {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM orders WHERE customer = ?", Integer.class, customer);
    }
}
