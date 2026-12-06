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
        String sql = String.format("SELECT count(*) FROM orders WHERE customer = '%s'", customer);
        return jdbcTemplate.queryForObject(sql, Integer.class); // expect: AAK-TAINT-JVM-005
    }

    @Tool("Load a pricing plugin")
    public Object loadPlugin(@P("class name") String className) throws Exception {
        return Class.forName(className).getDeclaredConstructor().newInstance(); // expect: AAK-TAINT-JVM-006 fallback: AAK-TAINT-JVM-006
    }
}
