def db():
    return psycopg.connect(host='db', dbname='phonebook', user='phonebook', password=os.environ['DB_PASSWORD'])
