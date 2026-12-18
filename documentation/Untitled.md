```
{
  $or: [
    { runtime: { $exists: false } },
    { plot: { $exists: false } }
  ]
}
```


```
{
  $or: [
    { runtime: null },
    { plot: null }
  ]
}
```