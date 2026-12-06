require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    first(command)
  end

  def self.first(value)
    second(value)
  end

  def self.second(value)
    system(value)
  end
end
