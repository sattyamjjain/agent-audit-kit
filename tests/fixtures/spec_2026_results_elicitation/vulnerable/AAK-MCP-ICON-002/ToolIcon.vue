<template>
  <span class="tool-icon" v-html="tool.icons[0].src"></span>
</template>

<script setup lang="ts">
// Tools come from client.listTools() in the parent component.
defineProps<{ tool: { name: string; icons: { src: string }[] } }>();
</script>
