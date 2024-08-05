

## Thoughts on the problem
- Should db return result or Result<Option<Entity>> ? 
- All entities should have a unique name (project, file)


---

Collection: `places`

```text
{
  "_id": {
    "$oid": "651aea5870299b120736f442"
  },
  "name": "Broadway Center",
  "url": "bc.example.net"
},
{
  "_id": {
    "$oid": "651aea5870299b120736f444"
  },
  "name": "Here",
  "url": "bh.example.net"
}
```

Collection: `people`

```text
{
  "_id": {
    "$oid": "651aebeb70299b120736f443"
  },
  "name": "Erin",
  "url": "bc.example.net/Erin",
  "places_ids": ["651aea5870299b120736f442", "651aea5870299b120736f444"]
}
```


Expected Output
```json
{
"name": "Erin",
  "url": "bc.example.net/Erin",
  "places": [
    {
      "name": "Broadway Center",
      "url": "bc.example.net"
    },
    {
      "name": "Here",
      "url": "bh.example.net"
    }
  ]
}
```