require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    run(command)
  end

  def self.run(line)
    system(line)
  end
end
