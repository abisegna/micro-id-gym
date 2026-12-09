<script>
  let { data } = $props()
</script>

<h1>SvelteKit Auth Example</h1>
{#if data.session}
  <p>Signed in as {data.session.user?.email}</p>
{:else}
  <p>You are not signed in. <a href="/auth/signin">Sign in</a></p>
{/if}
