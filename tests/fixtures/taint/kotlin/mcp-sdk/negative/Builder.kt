package demo

// `addTool` of a builder of the project's own, not the MCP Kotlin SDK's.
fun register(builder: PipelineBuilder) {
    builder.addTool("step") { input ->
        Runtime.getRuntime().exec(input)
    }
}
