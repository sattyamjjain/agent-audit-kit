require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    Object.const_get(command).new.run
  end
end
