# Keycloak fetchers: details

To set up the access, see the [Keycloak page](README.md).

## A client in the master realm

You can keep the client in `master` and read a different realm. Two things change:

1. Assign the roles from the `REALM-realm` client in `master`, not from `realm-management`. For the realm `example`, this is `example-realm`. To read `master` itself, use `master-realm`.
2. Tell the fetchers where the client is:

```bash
paramify manifest set-platform-config keycloak auth_realm=master -f keycloak
```

Keycloak docs: [Admin access control](https://www.keycloak.org/docs/latest/server_admin/index.html#_per_realm_admin_permissions).

## What the fetchers never copy

- Client secrets, and secrets in the identity provider and user federation settings
- Email addresses, names and attributes of users (a username can be an email address)
- In the event evidence: usernames, user IDs and IP addresses

The fetchers send one `POST` to get a token. All the other calls are `GET` calls below `/admin/realms/REALM`.

## Inactive accounts

`keycloak_users_and_roles` finds the last sign-in of each user in the stored events. Set the expiration of the user events to more days than `inactive_days`. If the stored events do not go back that far, Keycloak cannot show who is inactive.
